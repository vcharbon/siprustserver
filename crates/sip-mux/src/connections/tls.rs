//! TLS both ways: a party proves its own name to the system under test, and the system
//! proves the name of the address reached.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use sip_clock::Clock;
use sip_net::stream::{PeerName, Securing};
use sip_tls::{Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};

/// An address of the system under test and the name its certificate is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    pub name: String,
    pub address: SocketAddr,
}

impl std::str::FromStr for Outside {
    type Err = String;

    /// Reads `name@ip:port`.
    fn from_str(text: &str) -> Result<Self, String> {
        let (name, address) =
            text.split_once('@').ok_or_else(|| format!("{text:?} is no name@ip:port"))?;
        let address = address.parse().map_err(|e| format!("{text:?}: {e}"))?;
        PeerName::new(name).map_err(|_| format!("{text:?}: {name:?} is no name"))?;
        Ok(Self { name: name.to_string(), address })
    }
}

/// One party: where it is bound and what it proves itself with.
pub struct Party {
    pub bound: SocketAddr,
    pub name: String,
    pub own: OwnCertificate,
}

/// The parties of a run and who vouches for the system under test.
pub struct TlsParties {
    parties: Vec<Party>,
    authority: Authority,
    outsides: Vec<Outside>,
    clock: Clock,
}

impl TlsParties {
    pub fn new(
        parties: Vec<Party>,
        authority: Authority,
        outsides: Vec<Outside>,
        clock: Clock,
    ) -> Self {
        Self { parties, authority, outsides, clock }
    }

    /// The parties of `roles`, `<role>.pem` and `<role>.key` of `dir` each, under the
    /// authority of its `ca.pem`.
    pub fn read(
        dir: &Path,
        roles: &[(&str, SocketAddr)],
        outsides: Vec<Outside>,
        clock: Clock,
    ) -> Result<Self, String> {
        let file = |name: String| {
            let path = dir.join(name);
            std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
        };
        let authority = Authority::from_pem("system", &file("ca.pem".to_string())?);
        let authority = authority.map_err(|e| e.to_string())?;
        let party = |(role, bound): &(&str, SocketAddr)| {
            let (chain, key) = (file(format!("{role}.pem"))?, file(format!("{role}.key"))?);
            let own = OwnCertificate::from_pem(&chain, &key).map_err(|e| format!("{role}: {e}"))?;
            Ok(Party { bound: *bound, name: (*role).to_string(), own })
        };
        let parties = roles.iter().map(party).collect::<Result<_, String>>()?;
        Ok(Self::new(parties, authority, outsides, clock))
    }

    /// What secures the endpoint bound at `at`.
    pub fn securing(&self, at: SocketAddr) -> Result<Arc<dyn Securing>, String> {
        let party = self.parties.iter().find(|party| party.bound == at);
        let party = party.ok_or_else(|| format!("no certificate is stated for {at}"))?;
        let named = |outside: &Outside| PeerEntry {
            pattern: outside.name.clone(),
            authority: None,
            peer: None,
        };
        let to = |outside: &Outside| {
            Ok(Destination {
                place: outside.address.into(),
                server_name: outside.name.clone(),
                peer: PeerName::new(&outside.name).map_err(|e| e.to_string())?,
                authorities: vec![self.authority.clone()],
                own: None,
                stay_connected: true,
            })
        };
        let policy = NamedPeers::new(self.outsides.iter().map(named).collect());
        let settings = TlsSettings {
            destinations: self.outsides.iter().map(to).collect::<Result<_, String>>()?,
            ..TlsSettings::new(
                party.own.clone(),
                vec![party.name.clone()],
                vec![self.authority.clone()],
                Arc::new(policy),
            )
        };
        let tls = Tls::new(&settings, self.clock.clone()).map_err(|e| e.to_string())?;
        Ok(Arc::new(tls))
    }
}
