//! The homes a host states for its node (ADR-0077), checked at
//! [`bind`](crate::RunnerEnv::bind) before any socket is bound: the first is
//! the one `B2BUA_LISTEN` binds and `B2BUA_ADVERTISE` states, named by
//! [`RunnerEnv::first_home`]; each further one binds the one address its legs
//! state ([`RunnerEnv::further_homes`]). A node of several homes binds the
//! address each home states, so it never binds a private address while its
//! legs state a public one.

use std::net::SocketAddr;

use b2bua::config::{Front, Home, HomeAddress};

use crate::RunnerEnv;

/// A home of the node beyond the first, as its host states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FurtherHome {
    /// The name a route states to dial a leg on this home, and a caller's leg
    /// arriving on it is told by.
    pub name: String,
    /// The `ip:port` the home's socket binds and every Via and Contact of a
    /// leg on it states.
    pub address: SocketAddr,
}

/// Why `env`, whose `B2BUA_LISTEN` resolved to `listen`, cannot be a node of
/// the several homes it states; nothing when it states none beyond the
/// first. Each line names what refuses it. Each home's own address is
/// [`configured`]'s to refuse.
pub(crate) fn refusal(env: &RunnerEnv, listen: SocketAddr) -> Option<String> {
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
    if env.addresses.front != Front::Standalone {
        return Some(
            "a further home behind the front proxy (B2BUA_MODE=proxied): homes serve a \
             standalone node, and every Contact here names the proxy"
                .to_string(),
        );
    }
    if listen.ip().is_unspecified() {
        return Some(format!(
            "B2BUA_LISTEN={listen} is a wildcard on a node of several homes: set it to the first \
             home's own address, B2BUA_ADVERTISE={}",
            env.addresses.advertise
        ));
    }
    if let Some(file) = &env.capture {
        return Some(format!(
            "B2BUA_CAPTURE={} on a node of several homes: a capture file holds the datagrams of \
             one endpoint, and each home binds one",
            file.display()
        ));
    }
    None
}

/// `home` as the node's configuration states it; `Err` names it and why no
/// socket binds it: a wildcard, a group address or port 0.
fn further_home(home: &FurtherHome) -> Result<Home, String> {
    let (name, address) = (&home.name, home.address);
    if address.port() == 0 {
        return Err(format!(
            "home {name:?} at {address} states port 0: a home binds the one address its legs state"
        ));
    }
    let ip = HomeAddress::try_from(address.ip())
        .map_err(|why| format!("home {name:?} at {address}: {why}"))?;
    Ok(Home { name: name.clone(), ip, port: address.port() })
}

/// The homes `env`'s configuration lists: none for a node of one home; else
/// the first, named, at the node's own address, then each further one in
/// order. `Err` names a home no socket binds.
pub(crate) fn configured(env: &RunnerEnv) -> Result<Vec<Home>, String> {
    let Some(name) = env.first_home.clone().filter(|_| !env.further_homes.is_empty()) else {
        return Ok(Vec::new());
    };
    let advertise = env.addresses.advertise;
    let ip = HomeAddress::try_from(advertise.ip())
        .map_err(|why| format!("B2BUA_ADVERTISE={advertise}: {why}"))?;
    let first = Home { name, ip, port: advertise.port() };
    std::iter::once(Ok(first)).chain(env.further_homes.iter().map(further_home)).collect()
}

/// The homes `homes` lists, each as `name=ip:port` (an IPv6 address
/// bracketed), for the start line.
pub(crate) fn listed(homes: &[Home]) -> String {
    let each = homes.iter().map(|home| {
        let address = SocketAddr::new(home.ip.ip(), home.port);
        format!("{}={address}", home.name)
    });
    each.collect::<Vec<_>>().join(" ")
}
