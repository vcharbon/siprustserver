//! The `LAB_*` variables, one spelling for the proxy and the worker.
//!
//! - `LAB_OUTSIDE`: the outside addresses, comma-separated, each
//!   `home=name@ip:port/transport`: the worker's home there, the name its certificate is
//!   for, `tcp` or `tls`.
//! - `LAB_TLS_DIR`: the directory [`certificates`](crate::certificates) wrote. Required
//!   with an address over TLS.
//! - `LAB_PEERS`: the names peers prove over TLS, comma-separated (`alice,bob,charlie`).
//! - `LAB_LINKS_FROM`: the proxy's own node address its links leave from. Proxy only.
//! - `LAB_PROXIES`: the addresses the links of the proxies come from, comma-separated.
//!   Worker only.
//! - `LAB_CALLEE`: the peer calls over TLS go to (`bob`). Worker only.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use sip_message::Transport;

/// How a variable is looked up.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// One outside address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    pub home: String,
    pub name: String,
    pub address: SocketAddr,
    pub transport: Transport,
}

impl Outside {
    pub fn is_secured(&self) -> bool {
        self.transport == Transport::Tls
    }

    /// The realm of the addresses over its transport: one door to a peer.
    pub fn realm(&self) -> String {
        format!("lab-{}", self.transport.to_string().to_ascii_lowercase())
    }
}

impl std::str::FromStr for Outside {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || format!("LAB_OUTSIDE: {text:?} is no home=name@ip:port/transport");
        let (home, rest) = text.split_once('=').ok_or_else(wrong)?;
        let (name, rest) = rest.split_once('@').ok_or_else(wrong)?;
        let (address, transport) = rest.rsplit_once('/').ok_or_else(wrong)?;
        let transport = match transport {
            "tcp" => Transport::Tcp,
            "tls" => Transport::Tls,
            _ => return Err(wrong()),
        };
        let address = address.parse().map_err(|_| wrong())?;
        Ok(Self { home: home.to_string(), name: name.to_string(), address, transport })
    }
}

fn listed<T>(
    lookup: Lookup<'_>,
    variable: &str,
    read: impl Fn(&str) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let stated = lookup(variable).ok_or_else(|| format!("{variable} is required"))?;
    stated.split(',').map(str::trim).filter(|one| !one.is_empty()).map(read).collect()
}

pub fn outsides(lookup: Lookup<'_>) -> Result<Vec<Outside>, String> {
    listed(lookup, "LAB_OUTSIDE", str::parse)
}

pub fn proxies(lookup: Lookup<'_>) -> Result<Vec<IpAddr>, String> {
    listed(lookup, "LAB_PROXIES", |one| one.parse().map_err(|e| format!("LAB_PROXIES: {e}")))
}

pub fn links_from(lookup: Lookup<'_>) -> Result<IpAddr, String> {
    let stated = lookup("LAB_LINKS_FROM").ok_or("LAB_LINKS_FROM is required")?;
    stated.parse().map_err(|e| format!("LAB_LINKS_FROM {stated:?}: {e}"))
}

pub fn peers(lookup: Lookup<'_>) -> Vec<String> {
    let stated = lookup("LAB_PEERS").unwrap_or_else(|| "alice,bob,charlie".to_string());
    stated.split(',').map(|one| one.trim().to_string()).collect()
}

pub fn callee(lookup: Lookup<'_>) -> String {
    lookup("LAB_CALLEE").unwrap_or_else(|| "bob".to_string())
}

pub fn tls_dir(lookup: Lookup<'_>) -> Result<PathBuf, String> {
    let stated = lookup("LAB_TLS_DIR");
    stated.map(PathBuf::from).ok_or_else(|| "LAB_TLS_DIR is required over TLS".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_outside_address_states_its_home_name_and_transport() {
        let read: Outside = "sip1=sip1.example@192.0.2.1:5061/tls".parse().expect("reads");
        assert_eq!((read.home.as_str(), read.name.as_str()), ("sip1", "sip1.example"));
        assert_eq!(read.address, "192.0.2.1:5061".parse().expect("an address"));
        assert!(read.is_secured());
        assert_eq!(read.realm(), "lab-tls");
        for wrong in ["", "sip1", "sip1=192.0.2.1:5061/tls", "sip1=a@192.0.2.1:5061/udp"] {
            assert!(wrong.parse::<Outside>().is_err(), "{wrong:?}");
        }
    }
}
