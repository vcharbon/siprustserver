//! Why a worker was not spawned on the homes its configuration states
//! ([`B2buaCore::spawn_homed`](super::B2buaCore::spawn_homed),
//! [`B2buaCore::spawn`](super::B2buaCore::spawn)).

use std::net::SocketAddr;

use sip_message::Transport;
use sip_net::UdpEndpoint;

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
    /// Several homes on a replicated worker with no front proxy: a message one worker
    /// hands to another names no home (ADR-0080).
    Replicated {
        /// The homes the configuration states.
        stated: usize,
    },
    /// A replicated worker given a media relay that secures media: it holds
    /// the media keys of its calls in memory alone, and the handles a record
    /// names them by mean nothing on another node (ADR-0095).
    #[cfg(feature = "media")]
    ReplicatedKeys,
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
    /// The messages of a home are carried by another transport than its endpoint's: one
    /// over TLS needs an endpoint that secures its connections.
    Transport {
        /// The home's place, the first zero.
        place: usize,
        /// The transport that carries them ([`B2buaConfig::home_carrier`]).
        stated: Transport,
    },
}

/// `config` states one home at most, all a worker of one endpoint serves.
pub(super) fn check_one_endpoint(config: &B2buaConfig) -> Result<(), HomesRefused> {
    match config.home_count() {
        1 => Ok(()),
        stated => Err(HomesRefused::OneEndpoint { stated }),
    }
}

/// `deps` wire no replication where the relay `anchor` secures media.
#[cfg(feature = "media")]
pub(super) fn check_keys(
    deps: &super::B2buaDeps,
    anchor: Option<&crate::anchor::MediaRelay>,
) -> Result<(), HomesRefused> {
    let secures = anchor.is_some_and(|given| given.port.secures_media());
    if secures && deps.replication.is_some() {
        return Err(HomesRefused::ReplicatedKeys);
    }
    Ok(())
}

/// Each of `bound`, the local addresses of a worker's endpoints in their
/// homes' order, is its home's under `config`: the home's port, and its IP
/// address unless bound to a wildcard, which names no address to compare;
/// an IPv4-mapped IPv6 address is the IPv4 one.
pub(super) fn check_bound(
    config: &B2buaConfig,
    bound: impl Iterator<Item = SocketAddr>,
) -> Result<(), HomesRefused> {
    for (home, bound) in config.homes.iter().zip(bound) {
        let ip = bound.ip().to_canonical();
        let same_ip = ip.is_unspecified() || ip == home.ip.ip();
        if bound.port() != home.port || !same_ip {
            let stated = SocketAddr::new(home.ip.ip(), home.port).to_string();
            return Err(HomesRefused::Bound { home: home.name.clone(), stated, bound });
        }
    }
    Ok(())
}

/// Each of `endpoints`, a worker's in their homes' order, is what carries the
/// messages of its home under `config`.
pub(super) fn check_transports<'a>(
    config: &B2buaConfig,
    endpoints: impl Iterator<Item = &'a dyn UdpEndpoint>,
) -> Result<(), HomesRefused> {
    check_carriers(config, endpoints.map(UdpEndpoint::transport))
}

/// [`check_transports`] of the transports of the endpoints.
fn check_carriers(
    config: &B2buaConfig,
    carriers: impl Iterator<Item = Transport>,
) -> Result<(), HomesRefused> {
    for (place, carrier) in (0..=u8::MAX).zip(carriers) {
        let stated = config.carrier_at(place);
        if stated != carrier {
            return Err(HomesRefused::Transport { place: usize::from(place), stated });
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
                "{stated} homes on a replicated worker with no front proxy: a message one worker \
                 hands to another names no home"
            ),
            #[cfg(feature = "media")]
            Self::ReplicatedKeys => f.write_str(
                "a media relay that secures media on a replicated worker: the media keys of its \
                 calls are on that worker alone",
            ),
            Self::Bound { home, stated, bound } => {
                write!(f, "home {home:?} states {stated} and its endpoint is bound to {bound}")
            }
            Self::Transport { place, stated } => {
                write!(f, "home {place} states {stated}, which its endpoint does not carry")
            }
        }
    }
}

impl std::error::Error for HomesRefused {}

#[cfg(test)]
#[path = "homes_refused_tests.rs"]
mod tests;

#[cfg(all(test, feature = "media"))]
#[path = "replicated_keys_tests.rs"]
mod replicated_keys_tests;
