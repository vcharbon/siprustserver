//! [`TlsSettings`], and what they become once checked whole.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{DnsName, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ServerConfig};
use sip_net::stream::PeerName;

use crate::authority::Authority;
use crate::crypto::{provider, CertificateTime};
use crate::dialled::{client_config, ServerChain};
use crate::judging::{Judging, KeyUse, Purpose};
use crate::own::OwnCertificate;
use crate::policy::PeerPolicy;
use crate::served::server_config;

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
    pub key_use: KeyUse,
    /// Accepts a revocation list past its next update: who is revoked since is
    /// not known. Refused otherwise, with every new peer it covers.
    pub stale_revocation_lists: bool,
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
    /// The peers this side may connect to. No other address is dialled.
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
            stale_revocation_lists: false,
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
    #[error("a revocation list of the authority {label:?}: {why}")]
    BadRevocationList { label: String, why: String },
    #[error("two authorities are {0:?}, or share a certificate with it")]
    SameAuthority(String),
    #[error("no authority is stated and every peer must show a certificate: nobody could connect")]
    NoAuthority,
    #[error("{0:?} is no server name")]
    ServerName(String),
    #[error("the peers' policy: {0}")]
    Policy(String),
    #[error("the address {0} is stated twice")]
    SameAddress(String),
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
    pub destinations: HashMap<SocketAddr, Ready>,
    /// For a peer that must show a certificate.
    pub mutual: Arc<ServerConfig>,
    /// For the addresses of [`without_certificate`](Self::without_certificate).
    pub one_way: Arc<ServerConfig>,
    pub judged_every: Duration,
}

fn domain(name: &str) -> Result<ServerName<'static>, SettingsRefused> {
    let refused = || SettingsRefused::ServerName(name.to_string());
    let read = DnsName::try_from(name.to_ascii_lowercase()).map_err(|_| refused())?;
    if name.ends_with('.') {
        return Err(refused());
    }
    Ok(ServerName::DnsName(read))
}

/// No two of `authorities` have one label or one certificate: a list that one
/// states and the other does not would be passed by.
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
        let labels: Vec<Arc<str>> = self.authorities.iter().map(|a| a.label().clone()).collect();
        self.policy.check(&labels).map_err(SettingsRefused::Policy)?;
        self.check_one_way(&labels)?;
        self.warn_late(now);

        let names = self.server_names.iter().map(|name| domain(name));
        let names = names.collect::<Result<Vec<_>, _>>()?;
        let own = self.own.certified(&provider, now, &names)?;
        let all: Vec<Authority> = self.every_authority().cloned().collect();
        let standing = |stated: &[Authority]| {
            stated.iter().map(|one| one.standing(&all)).collect::<Result<Arc<[_]>, _>>()
        };
        let judging = Judging {
            algorithms: provider.signature_verification_algorithms,
            purpose: Purpose::Peer(self.key_use),
            stale_lists: self.stale_revocation_lists,
            lists: all.iter().flat_map(|authority| authority.lists()).cloned().collect(),
        };
        let authorities = standing(&self.authorities)?;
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
            let address = SocketAddr::new(to.address.ip().to_canonical(), to.address.port());
            check_distinct(&to.authorities)?;
            if to.authorities.is_empty() {
                return Err(SettingsRefused::NoAuthority);
            }
            let judging = Judging { purpose: Purpose::Server, ..judging.clone() };
            let chain = ServerChain { authorities: standing(&to.authorities)?, judging };
            Ok((address, self.ready(to, &own, (clock, now), Arc::new(chain))?))
        };
        let destinations = self.destinations.iter().map(ready).collect::<Result<Vec<_>, _>>()?;
        Ok(Serving {
            server_names: names.iter().map(|name| name.to_str().into_owned()).collect(),
            server_name_required: self.server_name_required,
            judging: judging.clone(),
            sip_uri_names: self.sip_uri_names,
            policy: self.policy.clone(),
            without_certificate: by_address(
                without.map(|(ip, peer)| (ip.to_canonical(), peer.clone())),
            )?,
            destinations: by_address(destinations.into_iter())?,
            mutual: config(true)?,
            one_way: config(false)?,
            authorities,
            judged_every: self.judged_every,
        })
    }

    /// Those trusted for either way.
    fn every_authority(&self) -> impl Iterator<Item = &Authority> {
        self.authorities.iter().chain(self.destinations.iter().flat_map(|to| &to.authorities))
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

    /// Says which authorities have a revocation list out of date. That is no
    /// refusal: it would hold back what else the settings change, a revocation
    /// by another authority among it.
    fn warn_late(&self, now: UnixTime) {
        for authority in self.every_authority() {
            if authority.is_late(now) {
                let new_peers = if self.stale_revocation_lists { "accepted" } else { "refused" };
                tracing::warn!(
                    authority = %authority.label(),
                    new_peers,
                    "a revocation list is out of date"
                );
            }
        }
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
