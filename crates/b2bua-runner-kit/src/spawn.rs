//! [`RunnerBase::spawn`]: the core started on a configuration checked whole,
//! under the process's poll watchdog (ADR-0057 §6); with the `media`
//! feature, `RunnerBase::spawn_anchored` gives it the runner's media relay.

use std::sync::Arc;

use b2bua::rules::ServiceDef;
use b2bua::{B2buaCore, B2buaDeps, HomesRefused};
use sip_net::UdpEndpoint;

use crate::{ConfigCheck, RunnerBase};

impl RunnerBase {
    /// Check the final composed configuration once — `check` holds the
    /// runner's own relations, the generic ones are added here
    /// ([`ConfigCheck`]) — then spawn the core over one boxed clone of the
    /// shared endpoint, composing `services` (ADR-0016) above the defaults,
    /// and start the poll watchdog over it. `Err` is the boot refusal naming
    /// every violated relation, a configuration of several homes, or a
    /// thread's CPU time that does not read; nothing is served then.
    pub fn spawn(
        &self,
        deps: B2buaDeps,
        services: Vec<ServiceDef>,
        check: ConfigCheck,
    ) -> Result<Arc<B2buaCore>, String> {
        self.spawn_checked(deps, check, |endpoint, deps| {
            B2buaCore::spawn_with_services(endpoint, deps, services)
        })
    }

    /// [`spawn`](Self::spawn), the core given the media relay `relay`
    /// (`B2buaCore::spawn_anchored`): every call it routes holds a session
    /// of it and its descriptions name the relay. `None` anchors no call, as
    /// [`spawn`](Self::spawn) does.
    #[cfg(feature = "media")]
    pub fn spawn_anchored(
        &self,
        deps: B2buaDeps,
        services: Vec<ServiceDef>,
        check: ConfigCheck,
        relay: Option<b2bua::anchor::MediaRelay>,
    ) -> Result<Arc<B2buaCore>, String> {
        self.spawn_checked(deps, check, |endpoint, deps| {
            B2buaCore::spawn_anchored(endpoint, deps, services, None, relay)
        })
    }

    /// The core `start` spawns over one boxed clone of the shared endpoint,
    /// once `check` and the generic relations hold, under the poll watchdog.
    /// A configuration of several homes is refused: the runner binds one
    /// endpoint, which serves the first home alone.
    fn spawn_checked(
        &self,
        deps: B2buaDeps,
        mut check: ConfigCheck,
        start: impl FnOnce(Box<dyn UdpEndpoint>, B2buaDeps) -> Result<B2buaCore, HomesRefused>,
    ) -> Result<Arc<B2buaCore>, String> {
        check.generic(&self.env, &deps);
        check.into_result()?;
        let endpoint: Box<dyn UdpEndpoint> = Box::new(self.endpoint.clone());
        let core = Arc::new(start(endpoint, deps).map_err(|refused| refused.to_string())?);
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
