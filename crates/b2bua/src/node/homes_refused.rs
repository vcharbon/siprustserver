//! Why a worker was not spawned on the homes its configuration states
//! ([`B2buaCore::spawn_homed`](super::B2buaCore::spawn_homed),
//! [`B2buaCore::spawn`](super::B2buaCore::spawn)).

use std::net::{IpAddr, SocketAddr};

use crate::config::B2buaConfig;

/// Why the homes a worker was given were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomesRefused {
    /// The configuration's homes fail their check: its findings.
    Config(String),
    /// The worker was given another number of endpoints than the homes its
    /// configuration states.
    Endpoints {
        /// The homes the configuration states.
        stated: usize,
        /// The endpoints given.
        given: usize,
    },
    /// A spawn of one endpoint given a configuration of several homes: one
    /// endpoint serves the first home alone, so a leg on another would never
    /// leave.
    OneEndpoint {
        /// The homes the configuration states.
        stated: usize,
    },
    /// The transaction layer refused the homes, nothing spawned.
    Layer(sip_txn::SpawnError),
    /// Several homes on a worker whose replication is wired: a seed names no
    /// home (ADR-0077), so homes serve a standalone node.
    Replicated {
        /// The homes the configuration states.
        stated: usize,
    },
    /// The endpoint at a home's place is bound to another address than the
    /// home states.
    Bound {
        /// The home's name.
        home: String,
        /// The address the home states, `ip:port`.
        stated: String,
        /// The endpoint's local address.
        bound: SocketAddr,
    },
}

/// `config` states one home at most, all a worker of one endpoint serves.
pub(super) fn check_one_endpoint(config: &B2buaConfig) -> Result<(), HomesRefused> {
    match config.home_count() {
        1 => Ok(()),
        stated => Err(HomesRefused::OneEndpoint { stated }),
    }
}

/// Each of `bound`, the local addresses of a worker's endpoints in their
/// homes' order, is its home's under `config`: the home's port, and its IP
/// address unless bound to a wildcard, which names no address to compare.
pub(super) fn check_bound(
    config: &B2buaConfig,
    bound: impl Iterator<Item = SocketAddr>,
) -> Result<(), HomesRefused> {
    for (home, bound) in config.homes.iter().zip(bound) {
        let ip = home.ip.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok();
        let same_ip = bound.ip().is_unspecified() || ip == Some(bound.ip());
        if bound.port() != home.port || !same_ip {
            let stated = format!("{}:{}", home.ip, home.port);
            return Err(HomesRefused::Bound { home: home.name.clone(), stated, bound });
        }
    }
    Ok(())
}

impl std::fmt::Display for HomesRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(findings) => f.write_str(findings),
            Self::Endpoints { stated, given } => {
                write!(f, "{stated} homes stated and {given} endpoints given: one per home")
            }
            Self::OneEndpoint { stated } => write!(
                f,
                "{stated} homes stated to a spawn of one endpoint, which serves the first home \
                 alone: a worker of several homes is spawned on one endpoint per home"
            ),
            Self::Layer(refused) => write!(f, "the transaction layer refused the homes: {refused}"),
            Self::Replicated { stated } => write!(
                f,
                "{stated} homes on a replicated worker: a seed names no home, so several homes \
                 serve a standalone node only"
            ),
            Self::Bound { home, stated, bound } => {
                write!(f, "home {home:?} states {stated} and its endpoint is bound to {bound}")
            }
        }
    }
}

impl std::error::Error for HomesRefused {}

#[cfg(test)]
#[path = "homes_refused_tests.rs"]
mod tests;
