//! The reference worker behind that proxy: every call goes to one callee, over the
//! transport its caller came on.

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallRequest, NewCallResponse, ScriptedDecisionEngine};
use b2bua_runner_kit::{Connections, Links, OutsideHome, RunnerEnv};
use sip_message::header::{HeaderValue, Via};
use sip_message::{SipStr, Transport};

use crate::settings::{self, Lookup};

/// `env` with a home for each outside address, and the links of the proxies let in.
pub fn behind(env: &mut RunnerEnv, lookup: Lookup<'_>) -> Result<Connections, String> {
    env.first_home = Some("udp".to_string());
    let home = |outside: settings::Outside| {
        let mut home = OutsideHome::new(&outside.home, outside.address, outside.transport);
        home.contact_host = outside.is_secured().then(|| outside.name.clone());
        home.realm = Some(outside.realm());
        home
    };
    env.outside_homes = settings::outsides(lookup)?.into_iter().map(home).collect();
    let proxies = settings::proxies(lookup)?;
    Ok(Connections::default()
        .linked(Links::from(move |ip| proxies.iter().any(|block| block.holds(ip)))))
}

/// Where calls go.
pub struct Callee {
    /// The peer a call over TLS goes to.
    pub peer: String,
    pub host: String,
    pub port: u16,
    /// Over TCP and TLS, at the caller's own address in place of `host`, that many ports
    /// after its own.
    pub port_after: Option<u16>,
}

/// Routes every call to `callee`.
pub fn routing(callee: Callee) -> ScriptedDecisionEngine {
    let route = move |request: &NewCallRequest| {
        let (over, caller) = carrier(request);
        let beside = callee.port_after.filter(|_| over != Transport::Udp).zip(caller);
        let beside = beside.map(|(after, (host, port))| (host, port.saturating_add(after)));
        let (host, port) = beside.unwrap_or_else(|| (callee.host.clone(), callee.port));
        let mut route = route_to(&host, port);
        route.destination = route.destination.over(over);
        route.destination.peer = (over == Transport::Tls).then(|| callee.peer.clone());
        NewCallResponse::Route(route)
    };
    ScriptedDecisionEngine::builder().fallback(route).build()
}

/// What the caller's own Via states, the last, under the proxy's: its transport and its
/// address.
fn carrier(request: &NewCallRequest) -> (Transport, Option<(String, u16)>) {
    let own = request.via.last().and_then(|via| Via::parse(&SipStr::owned(via.as_str())).ok());
    let over = match own.as_ref().map(|via| via.transport().to_ascii_uppercase()).as_deref() {
        Some("TLS") => Transport::Tls,
        Some("TCP") => Transport::Tcp,
        _ => Transport::Udp,
    };
    let address = |via: Via| {
        let (host, port) = via.host_port();
        (host.to_string(), port)
    };
    (over, own.map(address))
}
