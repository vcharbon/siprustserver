//! The homes a host states for its node (ADR-0080), checked whole at
//! [`bind`](crate::RunnerEnv::bind) before any socket is bound: the first is
//! the one `B2BUA_LISTEN` binds and `B2BUA_ADVERTISE` states, named by
//! [`RunnerEnv::first_home`]; each further one binds the one address its legs
//! state, over the transport they do ([`RunnerEnv::further_homes`]). A host that names its first home
//! states a home. A node of several homes binds the address each home
//! states, so it never binds a private address while its legs state a public
//! one.

use std::net::SocketAddr;

use b2bua::config::{B2buaConfig, Front, Home, HomeAddress};
use sip_message::Transport;
use sip_net::StreamLimits;

use crate::{linked, ConfigCheck, RunnerEnv};

/// A home of the node beyond the first, as its host states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FurtherHome {
    /// The name a route states to dial a leg on this home, and a caller's leg
    /// arriving on it is told by.
    pub name: String,
    /// The `ip:port` the home's socket binds and every Via and Contact of a
    /// leg on it states; an IPv4-mapped address is the IPv4 one.
    pub address: SocketAddr,
    /// What its socket carries: datagrams over UDP, connections over TCP and TLS. One
    /// over TLS is bound with what secures it ([`Connections`](crate::Connections)).
    pub transport: Transport,
    /// The host the Contact of a leg on it states, where it is not `address`'s: the
    /// name of the certificate it shows, or a public address ([`Home::contact_host`]).
    pub contact_host: Option<String>,
    /// The messages that may wait on its socket, its brake engaging at the node's share
    /// of it. `None`: as many as on each socket of the node (`B2BUA_QUEUE`).
    pub queue_max: Option<usize>,
    /// The bounds of each of its connections; a home over UDP reads none.
    pub limits: StreamLimits,
}

impl FurtherHome {
    /// The home `name` at `address` over `transport`, all else as a home has it by
    /// default.
    pub fn new(name: &str, address: SocketAddr, transport: Transport) -> Self {
        Self {
            name: name.to_string(),
            address,
            transport,
            contact_host: None,
            queue_max: None,
            limits: StreamLimits::default(),
        }
    }
}

/// Why `env`, whose `B2BUA_LISTEN` resolved to `listen`, cannot be a node of
/// the homes it states; nothing when it states none. Each line names what
/// refuses it. The homes themselves are [`checked`]'s to refuse.
pub(crate) fn refusal(env: &RunnerEnv, listen: SocketAddr) -> Option<String> {
    if let Some(refusal) = linked::refusal(env) {
        return Some(refusal);
    }
    if env.first_home.is_none() && env.further_homes.is_empty() {
        return None;
    }
    if !env.outside_homes.is_empty() {
        return captured(env);
    }
    if env.addresses.front != Front::Standalone {
        return Some(
            "a home stated behind the front proxy (B2BUA_MODE=proxied): homes serve a \
             standalone node, and every Contact here names the proxy"
                .to_string(),
        );
    }
    let stated = env.further_homes.len();
    if stated == 0 {
        return None;
    }
    if env.first_home.is_none() {
        return Some(format!(
            "{stated} further home(s) stated and the first unnamed: a node of several homes \
             names its first home (RunnerEnv::first_home)"
        ));
    }
    if listen.ip().to_canonical().is_unspecified() {
        return Some(format!(
            "B2BUA_LISTEN={listen} is a wildcard on a node of several homes: set it to the first \
             home's own address, B2BUA_ADVERTISE={}",
            env.addresses.advertise
        ));
    }
    let advertise = env.addresses.advertise;
    if canonical(listen) != canonical(advertise) {
        return Some(format!(
            "B2BUA_LISTEN={listen} is not B2BUA_ADVERTISE={advertise} on a node of several \
             homes: the first home binds the address it states, so set B2BUA_LISTEN to \
             {advertise}"
        ));
    }
    captured(env)
}

/// The refusal of a node of several homes asked for a capture.
fn captured(env: &RunnerEnv) -> Option<String> {
    let file = env.capture.as_ref()?;
    Some(format!(
        "B2BUA_CAPTURE={} on a node of several homes: a capture file holds the datagrams of \
         one endpoint, and each home binds one",
        file.display()
    ))
}

/// The homes `env`'s configuration lists, checked whole by the core's own
/// check of homes ([`B2buaConfig::validate_homes`]): none when the first home
/// is unnamed; else the first, named, at the node's own address, then each
/// further or outside one in order. `Err` is the line refusing the boot.
pub(crate) fn checked(env: &RunnerEnv) -> Result<Vec<Home>, String> {
    let Some(name) = env.first_home.clone() else {
        return Ok(Vec::new());
    };
    let advertise = env.addresses.advertise;
    let ip = HomeAddress::try_from(advertise.ip())
        .map_err(|why| format!("B2BUA_ADVERTISE={advertise}: {why}"))?;
    let first = Home {
        name,
        ip,
        port: advertise.port(),
        transport: Transport::Udp,
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    let homes = std::iter::once(Ok(first))
        .chain(env.further_homes.iter().map(further_home))
        .chain(env.outside_homes.iter().map(|home| home.home(advertise)))
        .collect::<Result<Vec<_>, _>>()?;
    let config = B2buaConfig {
        sip_local_ip: advertise.ip().to_string(),
        sip_local_port: advertise.port(),
        homes,
        front: env.addresses.front.clone(),
        ..Default::default()
    };
    let mut check = ConfigCheck::new();
    check.take(config.validate_homes());
    check.into_result()?;
    Ok(config.homes)
}

/// `home` as the node's configuration states it; `Err` names it and why no
/// socket binds it, or no Contact states its host: a wildcard or a group address, or a
/// text that is no host, or a bound that serves no connection.
fn further_home(home: &FurtherHome) -> Result<Home, String> {
    let (name, address) = (&home.name, home.address);
    let ip = HomeAddress::try_from(address.ip())
        .map_err(|why| format!("home {name:?} at {address}: {why}"))?;
    if home.transport != Transport::Udp {
        home.limits.validate().map_err(|why| format!("home {name:?} at {address}: {why}"))?;
    }
    let contact_host = home.contact_host.as_deref().map(str::parse).transpose();
    let contact_host = contact_host.map_err(|why| format!("home {name:?} at {address}: {why}"))?;
    Ok(Home {
        name: name.clone(),
        ip,
        port: address.port(),
        transport: home.transport,
        contact_host,
        contact_port: None,
        realm: None,
    })
}

/// `address` with its IP canonical: an IPv4-mapped address is the IPv4 one.
pub(crate) fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// The address `home`'s socket binds: its canonical IP and its port.
pub(crate) fn bound_at(home: &Home) -> SocketAddr {
    SocketAddr::new(home.ip.ip(), home.port)
}

/// The homes `homes` lists, each as `name=ip:port/transport` (an IPv6
/// address bracketed), for the start line.
pub(crate) fn listed(homes: &[Home]) -> String {
    let each =
        homes.iter().map(|home| format!("{}={}/{}", home.name, bound_at(home), home.transport));
    each.collect::<Vec<_>>().join(" ")
}
