//! [`PeerPolicy`]: which peer a verified certificate is, if any. The policy of
//! a deployment may be its own; [`NamedPeers`] is a list of names.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::DnsName;
use sip_net::stream::{PeerCertificate, PeerName};

/// Names the holder of a verified certificate.
///
/// It is asked once the handshake proved that the peer holds the key, again
/// when the settings change, and from time to time while the connection is open.
/// It runs on the task of that connection: it must not block. A policy that
/// panics refuses the peer.
pub trait PeerPolicy: Send + Sync {
    /// The peer that shows `certificate` from the address `from`; `None` refuses
    /// it. `from` is where the connection comes from, which a NAT may share: it
    /// proves nothing alone.
    fn name(&self, certificate: &PeerCertificate, from: SocketAddr) -> Option<PeerName>;

    /// Why this policy cannot serve a listener that trusts `authorities`, by
    /// their labels.
    fn check(&self, authorities: &[Arc<str>]) -> Result<(), String> {
        let _ = authorities;
        Ok(())
    }

    /// Those of `authorities` by which it may name some certificate `peer`; all
    /// of them where it cannot tell. Settings that give a peer a second way to
    /// be named are refused by it.
    fn authorities_of(&self, peer: &PeerName, authorities: &[Arc<str>]) -> Vec<Arc<str>>;
}

/// One line of [`NamedPeers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    /// A name a certificate states, or `*.` and a domain: any one label under
    /// it.
    pub pattern: String,
    /// The label of the authority that must vouch for the certificate. `None`
    /// where the listener trusts one alone.
    pub authority: Option<String>,
    /// The peer; `None` names it by the name its certificate states.
    pub peer: Option<PeerName>,
}

/// The peers of a listener by the names their certificates state, compared
/// without case.
///
/// An entry for the whole name comes before one with `*`. A certificate that
/// names two peers is refused. One whose own name holds `*` names a peer only by
/// an entry that states that very name and the peer.
#[derive(Debug, Clone, Default)]
pub struct NamedPeers {
    entries: Vec<PeerEntry>,
}

/// The domain under a pattern's or a name's `*.`.
fn under_star(name: &str) -> Option<&str> {
    name.strip_prefix("*.")
}

/// Whether `name` is one label under `domain`.
fn is_label_under(name: &str, domain: &str) -> bool {
    let one = |label: &str| !label.is_empty() && label != "*";
    name.split_once('.').is_some_and(|(label, rest)| one(label) && rest == domain)
}

impl PeerEntry {
    fn is_from(&self, authorities: &[Arc<str>]) -> bool {
        let stated = self.authority.as_deref();
        stated.is_none_or(|stated| authorities.iter().any(|label| **label == *stated))
    }

    /// The peer it gives a certificate that states `name`, which it matches.
    fn peer_named(&self, name: &str) -> Option<PeerName> {
        self.peer.clone().or_else(|| PeerName::new(name).ok())
    }

    /// Whether it gives some certificate the name `entry` gives another.
    fn could_name_a_peer_of(&self, entry: &PeerEntry) -> bool {
        match (self.peer_named(&self.pattern), entry.peer_named(&entry.pattern)) {
            (Some(mine), Some(its)) => mine == its,
            (Some(mine), None) => entry.is_over(&mine),
            (None, Some(its)) => self.is_over(&its),
            (None, None) => self.pattern == entry.pattern,
        }
    }

    /// Whether it is a `*` entry with no peer, and `name` is under it.
    fn is_over(&self, name: &PeerName) -> bool {
        under_star(&self.pattern).is_some_and(|domain| is_label_under(name.as_str(), domain))
    }
}

impl NamedPeers {
    pub fn new(entries: Vec<PeerEntry>) -> Self {
        let small =
            |entry: PeerEntry| PeerEntry { pattern: entry.pattern.to_ascii_lowercase(), ..entry };
        Self { entries: entries.into_iter().map(small).collect() }
    }

    /// The peer `name` stands for under one of `authorities`: that of the entry
    /// for the whole name, else of one with `*`.
    fn peer_of(&self, name: &str, authorities: &[Arc<str>]) -> Option<PeerName> {
        let of_authority = || self.entries.iter().filter(|entry| entry.is_from(authorities));
        let whole = of_authority().find(|entry| entry.pattern == name);
        let entry = whole.or_else(|| {
            of_authority()
                .find(|entry| under_star(&entry.pattern).is_some_and(|d| is_label_under(name, d)))
        });
        entry?.peer_named(name)
    }
}

/// Why `entry` alone cannot serve.
fn check_entry(entry: &PeerEntry, authorities: &[Arc<str>]) -> Result<(), String> {
    let pattern = &entry.pattern;
    let domain = under_star(pattern).unwrap_or(pattern);
    if DnsName::try_from(domain).is_err() || domain.ends_with('.') {
        return Err(format!("{pattern:?} is neither a name nor `*.` and a domain"));
    }
    match &entry.authority {
        Some(label) if !authorities.iter().any(|known| **known == **label) => {
            Err(format!("{pattern:?} states the authority {label:?}, which is not trusted here"))
        }
        None if authorities.len() > 1 => Err(format!(
            "{pattern:?} states no authority and {} are trusted: any of them could name this peer",
            authorities.len()
        )),
        _ => Ok(()),
    }
}

impl PeerPolicy for NamedPeers {
    fn name(&self, certificate: &PeerCertificate, _from: SocketAddr) -> Option<PeerName> {
        let named = certificate.names.iter();
        let mut peers = named.filter_map(|name| self.peer_of(name, &certificate.authorities));
        let peer = peers.next()?;
        peers.all(|other| other == peer).then_some(peer)
    }

    /// Each pattern reads, states its authority where several are trusted,
    /// appears once under an authority, and no entry can give a peer that
    /// another authority vouches for its name.
    fn check(&self, authorities: &[Arc<str>]) -> Result<(), String> {
        if self.entries.is_empty() && !authorities.is_empty() {
            return Err("it is empty, so no certificate names a peer".to_string());
        }
        for (nth, entry) in self.entries.iter().enumerate() {
            check_entry(entry, authorities)?;
            let under = |entry: &PeerEntry| {
                let stated = entry.authority.as_deref();
                stated.or(authorities.first().map(AsRef::as_ref)).map(str::to_string)
            };
            let mine = under(entry);
            let earlier = self.entries.iter().take(nth);
            let mut same = earlier.filter(|other| other.pattern == entry.pattern);
            if same.any(|other| under(other) == mine) {
                return Err(format!("{:?} is stated twice", entry.pattern));
            }
            let mut elsewhere = self.entries.iter().filter(|other| under(other) != mine);
            if let Some(other) = elsewhere.find(|other| other.could_name_a_peer_of(entry)) {
                return Err(format!(
                    "a peer of {:?} could be named by {:?} under another authority",
                    entry.pattern, other.pattern
                ));
            }
        }
        Ok(())
    }

    fn authorities_of(&self, peer: &PeerName, authorities: &[Arc<str>]) -> Vec<Arc<str>> {
        let names = |entry: &&PeerEntry| match entry.peer_named(&entry.pattern) {
            Some(its) => its == *peer,
            None => entry.is_over(peer),
        };
        let naming: Vec<_> = self.entries.iter().filter(names).collect();
        let by = |label: &&Arc<str>| naming.iter().any(|e| e.is_from(std::slice::from_ref(label)));
        authorities.iter().filter(by).cloned().collect()
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
