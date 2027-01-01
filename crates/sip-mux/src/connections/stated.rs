//! A party on connections as a file states it: the entry the replay's batch-spec and the
//! load generator's `--parties` share.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use scenario_harness::egress::Way;
use serde::Deserialize;
use sip_clock::Clock;
use sip_net::stream::Securing;

use super::{ByAddress, ConnectedParty, TlsParties};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Over {
    Tcp,
    Tls,
}

/// A party on connections as a tool's input states it, in JSON. A party of the run none
/// names is on UDP.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartySpec {
    /// Where the party is bound, `ip:port`: the address its endpoints are asked for at.
    pub address: SocketAddr,
    pub transport: Over,
    /// Whether the system may connect to the party. An attempt to connect to one that does
    /// not listen is closed unread, and counted.
    #[serde(default = "listens")]
    pub listens: bool,
    /// Where the party connects to the system: `ip:port` over TCP; over TLS `name@ip:port`,
    /// the name the system's certificate there is for.
    pub outsides: Vec<String>,
    /// Over TLS, the directory holding `ca.pem`, `<name>.pem` and `<name>.key`.
    #[serde(default)]
    pub certificates: Option<PathBuf>,
    /// Over TLS, the name the party's own certificate is for.
    #[serde(default)]
    pub name: Option<String>,
}

fn listens() -> bool {
    true
}

impl Over {
    /// What a call pinned to a party over it states: the name `own` the party proves, where
    /// it does not listen and the system has only its connection to send the call on.
    pub fn way(self, listens: bool, own: Option<&str>) -> Way {
        match self {
            Over::Tcp => Way { transport: Some("tcp"), peer: None },
            Over::Tls => {
                let peer = own.filter(|_| !listens).map(str::to_string);
                Way { transport: Some("tls"), peer }
            }
        }
    }
}

impl PartySpec {
    /// Where a call pinned to the party goes, and how.
    pub fn way(&self) -> (SocketAddr, Way) {
        (self.address, self.transport.way(self.listens, self.name.as_deref()))
    }

    /// Its connections to the system, as stated; an error says what of it is wrong.
    pub fn connected(&self, clock: &Clock) -> Result<ConnectedParty, String> {
        if self.address.port() == 0 || self.address.ip().is_unspecified() {
            return Err("it is bound at an address and a port of its own".to_string());
        }
        if self.outsides.is_empty() {
            return Err("outsides: it connects to no address of the system".to_string());
        }
        let securing = match self.transport {
            Over::Tcp => self.plain()?,
            Over::Tls => self.over_tls(clock)?,
        };
        Ok(ConnectedParty { at: self.address, securing, listens: self.listens })
    }

    /// Whether it keeps a connection to `address`.
    pub fn reaches(&self, address: SocketAddr) -> bool {
        let place = |stated: &String| stated.rsplit('@').next()?.parse::<SocketAddr>().ok();
        self.outsides.iter().filter_map(place).any(|at| at == address)
    }

    fn plain(&self) -> Result<Arc<dyn Securing>, String> {
        if self.certificates.is_some() || self.name.is_some() {
            return Err("certificates and a name are of a party on TLS".to_string());
        }
        let address = |stated: &String| {
            stated.parse::<SocketAddr>().map_err(|e| format!("outsides {stated:?}: {e}"))
        };
        let outsides = self.outsides.iter().map(address).collect::<Result<Vec<_>, _>>()?;
        Ok(Arc::new(ByAddress::new(&outsides)?))
    }

    fn over_tls(&self, clock: &Clock) -> Result<Arc<dyn Securing>, String> {
        let (Some(dir), Some(name)) = (&self.certificates, &self.name) else {
            return Err("over TLS it states its certificates and its name".to_string());
        };
        let outsides = self.outsides.iter().map(|stated| stated.parse()).collect::<Result<_, _>>();
        let own = [(name.as_str(), self.address)];
        TlsParties::read(dir, &own, outsides?, clock.clone())?.securing(self.address)
    }
}
