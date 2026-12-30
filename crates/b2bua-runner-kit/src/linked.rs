//! A worker behind a front proxy that holds the connections of its peers (ADR-0090): a
//! home for each outside address of the proxy over TCP or TLS, all served on the links
//! the proxies open to the worker's own address. A link states who the peer is and is
//! believed, over plain TCP: [`Links`] says whose may be one, and has no default.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use b2bua::config::{ContactHost, Front, Home, HomeAddress};
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::link::{LinkLimits, MayBeProxy, Outside, WorkerLinks, WorkerLinksOpts};

use crate::{homes_env, BoundHome, RunnerEnv};

/// A home of a worker behind the front proxy: one address at which the proxy holds
/// connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutsideHome {
    /// The name a route states to dial a leg on this home, and a caller's leg
    /// arriving on it is told by.
    pub name: String,
    /// The outside address, as the proxy is given it.
    pub address: SocketAddr,
    /// TCP or TLS, as its peers use it.
    pub transport: Transport,
    /// The host the Contact of a leg on it states, where it is not `address`'s: what the
    /// proxy advertises there.
    pub contact_host: Option<String>,
    /// The realm of the outside addresses that are one door to a peer
    /// ([`Home::realm`]). `None`: the address is alone.
    pub realm: Option<String>,
}

impl OutsideHome {
    /// The home `name` of the legs the proxy holds at `address` over `transport`.
    pub fn new(name: &str, address: SocketAddr, transport: Transport) -> Self {
        Self { name: name.to_string(), address, transport, contact_host: None, realm: None }
    }

    /// The home on a worker at `own`, as its configuration states it.
    pub(crate) fn home(&self, own: SocketAddr) -> Result<Home, String> {
        let named = |why: String| format!("home {:?} at {}: {why}", self.name, self.address);
        HomeAddress::try_from(self.address.ip()).map_err(named)?;
        if self.address.port() == 0 {
            return Err(named("the front proxy holds no connection at port 0".to_string()));
        }
        let host: ContactHost = match (&self.contact_host, self.address.ip().to_canonical()) {
            (Some(stated), _) => stated.parse(),
            (None, IpAddr::V4(ip)) => ip.to_string().parse(),
            (None, IpAddr::V6(ip)) => format!("[{ip}]").parse(),
        }
        .map_err(named)?;
        Ok(Home {
            name: self.name.clone(),
            ip: HomeAddress::try_from(own.ip()).map_err(named)?,
            port: own.port(),
            transport: self.transport,
            contact_host: Some(host),
            contact_port: Some(self.address.port()),
            realm: self.realm.clone(),
        })
    }

    fn outside(&self) -> Outside {
        Outside { transport: self.transport, address: self.address }
    }
}

/// How a worker takes the links of its front proxies.
#[derive(Clone)]
pub struct Links {
    /// Whether an address may be a front proxy's; a connection from any other is closed
    /// unread. It is the only thing that keeps a stranger from speaking for any peer: the
    /// addresses the proxies' links leave from and no wider, with a network policy
    /// that says the same.
    pub may_be_proxy: MayBeProxy,
    /// How soon the kernel finds a dead one is among them.
    pub limits: LinkLimits,
}

impl Links {
    /// From the addresses `may_be_proxy` holds for, all else by default.
    pub fn from(may_be_proxy: impl Fn(IpAddr) -> bool + Send + Sync + 'static) -> Self {
        Self { may_be_proxy: Arc::new(may_be_proxy), limits: LinkLimits::default() }
    }
}

impl fmt::Debug for Links {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Links").field("limits", &self.limits).finish_non_exhaustive()
    }
}

/// Why `env` cannot be a worker behind a proxy that holds connections; nothing where it
/// states no outside home.
pub(crate) fn refusal(env: &RunnerEnv) -> Option<String> {
    let stated = env.outside_homes.len();
    if stated == 0 {
        return None;
    }
    if env.addresses.front == Front::Standalone {
        return Some(format!(
            "{stated} outside home(s) on a standalone worker (B2BUA_MODE): its connections are \
             its own, RunnerEnv::further_homes"
        ));
    }
    if !env.further_homes.is_empty() {
        return Some(
            "a further home stated behind the front proxy (B2BUA_MODE=proxied): its peers reach \
             the proxy, RunnerEnv::outside_homes"
                .to_string(),
        );
    }
    if env.first_home.is_none() {
        return Some(format!(
            "{stated} outside home(s) stated and the first unnamed: a node of several homes \
             names its first home (RunnerEnv::first_home)"
        ));
    }
    let same = |a: &OutsideHome, b: &OutsideHome| {
        homes_env::canonical(a.address) == homes_env::canonical(b.address)
    };
    env.outside_homes.iter().enumerate().find_map(|(nth, home)| {
        let twin = env.outside_homes.iter().take(nth).find(|earlier| same(earlier, home))?;
        Some(format!(
            "homes {:?} and {:?} stand for one address of the front proxy, {}: what comes to it \
             is of one home",
            twin.name, home.name, home.address
        ))
    })
}

/// The links of the worker `env` states, taken at its own address, and a home on them for
/// each outside address. `Err` is the refusal of the boot.
pub(crate) async fn serve(
    env: &RunnerEnv,
    links: &Links,
    clock: Clock,
) -> Result<(WorkerLinks, Vec<BoundHome>), String> {
    let own = homes_env::canonical(env.addresses.advertise);
    let by_realm = env.outside_homes.iter().map(|home| (home.address, home.realm.as_deref()));
    let opts = WorkerLinksOpts {
        local: own,
        outsides: env.outside_homes.iter().map(OutsideHome::outside).collect(),
        doors: sip_net::link::doors(by_realm),
        may_be_proxy: links.may_be_proxy.clone(),
        limits: links.limits,
        clock,
    };
    let taken = WorkerLinks::listen(Arc::new(links.limits.sockets()), opts).await;
    let taken =
        taken.map_err(|e| format!("the front proxies' links are not taken at {own}: {e}"))?;
    let homes = env.outside_homes.iter().zip(taken.endpoints());
    let homes = homes.map(|(home, endpoint)| BoundHome {
        name: home.name.clone(),
        address: endpoint.local_addr(),
        endpoint: endpoint.into(),
    });
    let homes = homes.collect();
    Ok((taken, homes))
}
