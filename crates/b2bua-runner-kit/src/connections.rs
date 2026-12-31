//! [`Connections`]: what a host gives the homes of its node that take connections,
//! beside the values [`RunnerEnv`](crate::RunnerEnv) states them with. A home over TLS
//! is served by what secures it, or the boot is refused: none ever comes up plain.

use std::sync::Arc;

use b2bua::admission::Refusals;
use b2bua::config::Home;
use b2bua::message_limit::limited;
use poll_watchdog::runtime;
use sip_message::{CustomParser, Transport};
use sip_net::stream::{Securing, TrustZoneOf};
use sip_net::types::{BindUdpOpts, PreIngressHook};
use sip_net::{BindStreamOpts, MessageLimit, SignalingNetwork, StreamLimits, Traffic, UdpEndpoint};

use crate::{Links, RunnerEnv};

/// What secures each home over TLS, or the links of the front proxies that do, where the
/// peers of all are counted, and what holds them to a number of messages.
#[derive(Clone, Default)]
pub struct Connections {
    securing: Vec<(String, Arc<dyn Securing>)>,
    traffic: Arc<Traffic>,
    limit: Option<Arc<dyn MessageLimit>>,
    zone_of: Option<TrustZoneOf>,
    links: Option<Links>,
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

    /// The messages of the peers that connect, on every home, held to `limit`: a
    /// [`PeerRates`](sip_net::PeerRates), or one of the host's own. Without it, no peer
    /// is held to any but the bounds of its connections.
    pub fn limited_by(mut self, limit: Arc<dyn MessageLimit>) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The peers of its homes over TCP told apart by the trust zone `zone_of` gives their
    /// address: what one zone sends is of no call of another. Without it all are of one.
    /// Behind front proxies that hold the connections, those tell the zones.
    pub fn zoned_by(mut self, zone_of: TrustZoneOf) -> Self {
        self.zone_of = Some(zone_of);
        self
    }

    /// The worker is behind front proxies that hold connections: its outside homes
    /// ([`RunnerEnv::outside_homes`]) are served on their links, taken as `links` says.
    /// The proxies secure the peers and hold them to a limit, so neither is given here.
    pub fn linked(mut self, links: Links) -> Self {
        self.links = Some(links);
        self
    }

    pub(crate) fn links(&self) -> Option<&Links> {
        self.links.as_ref()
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

    /// Why the `homes` of `env` cannot be served with this: a home over TLS nothing
    /// secures, or what secures a home given twice, or for one that is not over TLS;
    /// outside homes and no links to serve them, or the reverse, or what is the proxy's to
    /// hold given for them.
    pub(crate) fn check(&self, env: &RunnerEnv, homes: &[Home]) -> Result<(), String> {
        if env.outside_homes.is_empty() {
            return match self.links {
                Some(_) => Err("the links of a front proxy are taken and no outside home is \
                                stated (RunnerEnv::outside_homes)"
                    .to_string()),
                None => self.check_secured(homes),
            };
        }
        let Some(links) = &self.links else {
            return Err(format!(
                "{} outside home(s) stated and no link taken to serve them (Connections::linked)",
                env.outside_homes.len()
            ));
        };
        if let Some((name, _)) = self.securing.first() {
            return Err(format!("home {name:?} is secured by the front proxy, not here"));
        }
        if self.limit.is_some() {
            return Err("the front proxy holds its peers to a limit of messages, not a worker \
                        behind it (Connections::limited_by)"
                .to_string());
        }
        links.limits.validate()
    }

    fn check_secured(&self, homes: &[Home]) -> Result<(), String> {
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
            let securing_on = securing.as_ref().map(|_| runtime::securing()).transpose()?;
            let opts =
                BindStreamOpts::new(opts).with_limits(limits).counted_in(self.traffic.clone());
            net.bind_stream(BindStreamOpts {
                securing,
                zone_of: self.zone_of.clone(),
                securing_on,
                ..opts
            })
            .await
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
