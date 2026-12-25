//! [`Connections`]: what a host gives the homes of its node that take connections,
//! beside the values [`RunnerEnv`](crate::RunnerEnv) states them with. A home over TLS
//! is served by what secures it, or the boot is refused: none ever comes up plain.

use std::sync::Arc;

use b2bua::admission::Refusals;
use b2bua::config::Home;
use b2bua::message_limit::limited;
use sip_message::{CustomParser, Transport};
use sip_net::stream::Securing;
use sip_net::types::{BindUdpOpts, PreIngressHook};
use sip_net::{BindStreamOpts, MessageLimit, SignalingNetwork, StreamLimits, Traffic, UdpEndpoint};

use crate::threads;

/// What secures each home over TLS, where the peers of all are counted, and what holds
/// them to a number of messages.
#[derive(Clone, Default)]
pub struct Connections {
    securing: Vec<(String, Arc<dyn Securing>)>,
    traffic: Arc<Traffic>,
    limit: Option<Arc<dyn MessageLimit>>,
}

impl Connections {
    /// The home named `home`, over TLS, secured by `securing`: a `sip_tls::Tls`, whose
    /// certificates and peers the host may replace while it serves.
    pub fn secured(mut self, home: &str, securing: Arc<dyn Securing>) -> Self {
        self.securing.push((home.to_string(), securing));
        self
    }

    /// The peers counted in `traffic`: how many apart, and in which groups.
    pub fn counted_in(mut self, traffic: Arc<Traffic>) -> Self {
        self.traffic = traffic;
        self
    }

    /// The messages of the authenticated peers, on every home, held to `limit`: a
    /// [`PeerRates`](sip_net::PeerRates), or one of the host's own. Without it, no peer
    /// is held to any but the bounds of its connections.
    pub fn limited_by(mut self, limit: Arc<dyn MessageLimit>) -> Self {
        self.limit = Some(limit);
        self
    }

    /// `brake`, the messages of peers held to the limit before it.
    pub(crate) fn limiting(
        &self,
        brake: PreIngressHook,
        (refusals, parser): (&Refusals, CustomParser),
    ) -> PreIngressHook {
        match &self.limit {
            None => brake,
            Some(limit) => {
                limited(limit.clone(), self.traffic.clone(), refusals.clone(), parser, brake)
            }
        }
    }

    pub(crate) fn traffic(&self) -> &Arc<Traffic> {
        &self.traffic
    }

    /// What secures `home`; `None` where it is over TCP. `Err`, the refusal of the
    /// boot, for one over TLS that nothing secures.
    pub(crate) fn of(&self, home: &Home) -> Result<Option<Arc<dyn Securing>>, String> {
        if home.transport != Transport::Tls {
            return Ok(None);
        }
        let given = self.securing.iter().find(|(name, _)| *name == home.name);
        let missing = || format!("home {:?} is over TLS and nothing secures it", home.name);
        given.map(|(_, securing)| Some(securing.clone())).ok_or_else(missing)
    }

    /// Why `homes` cannot be served with this: a home over TLS nothing secures, or
    /// what secures a home given twice, or for one that is not over TLS.
    pub(crate) fn check(&self, homes: &[Home]) -> Result<(), String> {
        for home in homes {
            self.of(home)?;
        }
        for (nth, (name, _)) in self.securing.iter().enumerate() {
            if self.securing.iter().take(nth).any(|(earlier, _)| earlier == name) {
                return Err(format!("home {name:?} is given twice what secures it"));
            }
            if !homes.iter().any(|home| home.name == *name && home.transport == Transport::Tls) {
                return Err(format!("no home {name:?} is over TLS: nothing there is to secure"));
            }
        }
        Ok(())
    }

    /// The endpoint of `home` on `net`, its socket bound with `opts` and its connections,
    /// if it takes any, held to `limits`. `Err` is the refusal of the boot: a bind
    /// failure, or an endpoint that carries another transport than its home states.
    pub(crate) async fn bind(
        &self,
        net: &dyn SignalingNetwork,
        (home, limits): (&Home, StreamLimits),
        opts: BindUdpOpts,
    ) -> Result<Arc<dyn UdpEndpoint>, String> {
        let addr = opts.addr;
        let bound = if home.transport == Transport::Udp {
            net.bind_udp(opts).await
        } else {
            let securing = self.of(home)?;
            let securing_on = securing.as_ref().map(|_| threads::securing()).transpose()?;
            let opts =
                BindStreamOpts::new(opts).with_limits(limits).counted_in(self.traffic.clone());
            net.bind_stream(BindStreamOpts { securing, securing_on, ..opts }).await
        };
        let endpoint: Arc<dyn UdpEndpoint> =
            bound.map_err(|e| crate::unbound_socket(addr, &e))?.into();
        let carried = endpoint.transport();
        if carried != home.transport {
            return Err(format!(
                "home {:?} is over {}, and its socket carries {carried}",
                home.name, home.transport
            ));
        }
        Ok(endpoint)
    }
}
