//! The reference worker behind that proxy: every call goes to one callee, over the
//! transport its caller came on.

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallRequest, NewCallResponse, ScriptedDecisionEngine};
use b2bua_runner_kit::{Connections, Links, OutsideHome, RunnerEnv};
use sip_message::Transport;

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
    Ok(Connections::default().linked(Links::from(move |ip| proxies.contains(&ip))))
}

/// Routes every call to `host:port`, or over TLS to the peer `callee`.
pub fn routing(host: &str, port: u16, callee: String) -> ScriptedDecisionEngine {
    let host = host.to_string();
    let route = move |request: &NewCallRequest| {
        let over = carrier(request);
        let mut route = route_to(&host, port);
        route.destination = route.destination.over(over);
        route.destination.peer = (over == Transport::Tls).then(|| callee.clone());
        NewCallResponse::Route(route)
    };
    ScriptedDecisionEngine::builder().fallback(route).build()
}

/// What the caller's own Via states: the last, under the proxy's.
fn carrier(request: &NewCallRequest) -> Transport {
    let own = request.via.last().map(|via| via.to_ascii_uppercase()).unwrap_or_default();
    match own {
        via if via.contains("/TLS ") => Transport::Tls,
        via if via.contains("/TCP ") => Transport::Tcp,
        _ => Transport::Udp,
    }
}
