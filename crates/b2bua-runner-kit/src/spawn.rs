//! [`RunnerBase::spawn`]: the core started on a configuration checked whole,
//! under the process's poll watchdog (ADR-0057 §6), on the first home's
//! endpoint, or on one endpoint per home where further homes are bound
//! (ADR-0077); with the `media` feature, `RunnerBase::spawn_anchored` gives it
//! the runner's media relay.

use std::sync::Arc;

use b2bua::rules::ServiceDef;
use b2bua::{B2buaCore, B2buaDeps, HomesRefused};
use sip_net::UdpEndpoint;

use crate::{ConfigCheck, RunnerBase};

/// The endpoints a spawn serves: the first home's alone on a node of one
/// home, else one per home, the first first.
enum Served {
    One(Box<dyn UdpEndpoint>),
    Homed(Vec<Box<dyn UdpEndpoint>>),
}

impl RunnerBase {
    /// Check the final composed configuration once — `check` holds the
    /// runner's own relations, the generic ones are added here
    /// ([`ConfigCheck`]) — then spawn the core over one boxed clone of each
    /// home's shared endpoint, composing `services` (ADR-0016) above the
    /// defaults, and start the poll watchdog over it. `Err` is the boot
    /// refusal naming every violated relation, the homes the core refuses
    /// ([`HomesRefused`]: several homes with replication wired, an endpoint
    /// bound elsewhere than its home), or a thread's CPU time that does not
    /// read; nothing is served then.
    pub fn spawn(
        &self,
        deps: B2buaDeps,
        services: Vec<ServiceDef>,
        check: ConfigCheck,
    ) -> Result<Arc<B2buaCore>, String> {
        self.spawn_checked(deps, check, |served, deps| match served {
            Served::One(endpoint) => B2buaCore::spawn_with_services(endpoint, deps, services),
            Served::Homed(endpoints) => B2buaCore::spawn_homed(endpoints, deps, services, None),
        })
    }

    /// [`spawn`](Self::spawn), the core given the media relay `relay`
    /// (`B2buaCore::spawn_anchored`, `B2buaCore::spawn_homed_anchored`):
    /// every call it routes holds a session of it and its descriptions name
    /// the relay. `None` anchors no call, as [`spawn`](Self::spawn) does.
    #[cfg(feature = "media")]
    pub fn spawn_anchored(
        &self,
        deps: B2buaDeps,
        services: Vec<ServiceDef>,
        check: ConfigCheck,
        relay: Option<b2bua::anchor::MediaRelay>,
    ) -> Result<Arc<B2buaCore>, String> {
        self.spawn_checked(deps, check, |served, deps| match served {
            Served::One(endpoint) => {
                B2buaCore::spawn_anchored(endpoint, deps, services, None, relay)
            }
            Served::Homed(endpoints) => {
                B2buaCore::spawn_homed_anchored(endpoints, deps, services, None, relay)
            }
        })
    }

    /// The endpoints the core serves: [`Self::endpoint`] alone with no
    /// further home bound, else it and each of [`Self::further_homes`] in
    /// order, the configuration's homes' order.
    fn served(&self) -> Served {
        let first: Box<dyn UdpEndpoint> = Box::new(self.endpoint.clone());
        if self.further_homes.is_empty() {
            return Served::One(first);
        }
        let further = self
            .further_homes
            .iter()
            .map(|home| -> Box<dyn UdpEndpoint> { Box::new(home.endpoint.clone()) });
        Served::Homed(std::iter::once(first).chain(further).collect())
    }

    /// The core `start` spawns over the endpoints the node serves, once
    /// `check` and the generic relations hold, under the poll watchdog.
    fn spawn_checked(
        &self,
        deps: B2buaDeps,
        mut check: ConfigCheck,
        start: impl FnOnce(Served, B2buaDeps) -> Result<B2buaCore, HomesRefused>,
    ) -> Result<Arc<B2buaCore>, String> {
        check.generic(&self.env, &deps);
        check.into_result()?;
        let core = Arc::new(start(self.served(), deps).map_err(|refused| refused.to_string())?);
        let watchdog = poll_watchdog::Watchdog::process();
        crate::shutdown::stuck::watch_core(
            watchdog,
            &core,
            self.env.stuck_poll_cpu,
            self.env.drain,
        )?;
        Ok(core)
    }
}
