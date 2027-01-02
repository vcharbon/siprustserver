//! The worker's two HTTP listeners for a runner that serves no call without
//! them: it takes them before its [bind](RunnerEnv::bind)
//! ([`RunnerEnv::probe_listeners`]) and serves them once the core is spawned
//! ([`RunnerBase::spawn_probe_server_on`]). Each refuses the start where
//! [`RunnerBase::spawn_probe_server`] leaves the server out.

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use b2bua::B2buaCore;
use probe_http::{AdminServer, ProbeServer, ProbeState};

use super::{log_operator_server, serve_probe};
use crate::{RunnerBase, RunnerEnv};

const METRICS: &str = "B2BUA_METRICS";
const ADMIN: &str = "B2BUA_ADMIN";

/// The listeners of the probe server and of the operator server, bound: no
/// other process takes their addresses. A connection made before they are
/// served waits for its answer.
pub struct ProbeListeners {
    probe: TcpListener,
    admin: TcpListener,
    serves: Option<ServesFn>,
}

/// Whether what the runner serves its calls with serves now.
pub type ServesFn = Arc<dyn Fn() -> bool + Send + Sync>;

impl ProbeListeners {
    /// These listeners, `/ready` reading NotReady while `serves` answers
    /// `false`, whatever it reads beside but Draining.
    pub fn ready_while(self, serves: ServesFn) -> Self {
        Self { serves: Some(serves), ..self }
    }
}

impl RunnerEnv {
    /// Listen at `B2BUA_METRICS` and `B2BUA_ADMIN`. `Err` is the boot refusal
    /// of [`refusal_at_bind`](Self::refusal_at_bind), or of an address the
    /// system refuses, naming its variable, the address and the system's error.
    pub fn probe_listeners(&self) -> Result<ProbeListeners, String> {
        let (_, metrics) = self.bound_addresses()?;
        Ok(ProbeListeners {
            probe: listening(METRICS, metrics)?,
            admin: listening(ADMIN, self.admin_addr)?,
            serves: None,
        })
    }
}

impl RunnerBase {
    /// The servers of [`spawn_probe_server`](Self::spawn_probe_server) on
    /// `listeners`. `Err` is the boot refusal of one that cannot be served.
    pub async fn spawn_probe_server_on(
        &self,
        listeners: ProbeListeners,
        core: &Arc<B2buaCore>,
        extra_metrics: Option<probe_http::MetricsFn>,
        heap: Option<probe_http::HeapDumpFn>,
    ) -> Result<(ProbeServer, AdminServer), String> {
        let (mut routes, live, operator) = self.probe_routes(core, extra_metrics, heap);
        if let Some(serves) = listeners.serves {
            let ready = routes.ready;
            routes.ready = Arc::new(move || match ready() {
                ProbeState::Ready if !serves() => ProbeState::NotReady,
                state => state,
            });
        }
        let probe = serve_probe(&self.name, listeners.probe, (routes, live))
            .map_err(|e| format!("{METRICS}: {e}"))?;
        let admin = AdminServer::serve_std(listeners.admin, operator)
            .map_err(|e| format!("{ADMIN}: {e}"))?;
        log_operator_server(&self.name, &admin);
        Ok((probe, admin))
    }
}

/// A listener at `at`, the address `variable` states; `Err` names both and
/// the system's error.
fn listening(variable: &str, at: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(at).map_err(|e| format!("{variable}: cannot listen at {at}: {e}"))
}
