//! The plain hosted system: what a hosted lane runs with nothing registered.
//! A B2BUA in its own process whose decisions honour a dial's `X-Api-Call`
//! destination (the upstream B2BUA runner's `route_all_to_with_limiter`), so
//! each call of a cell is pinned to the cell's egress endpoint by that header
//! on the INVITE opening its caller leg ([`destination_of`]). A system the
//! lane block states routes itself, to called addresses fixed before the run,
//! is sent no such header. No backend is asked anything, and nothing is
//! exported: the system's records stay in its process, for a collector to
//! read.
//!
//! Its one gate is the plain system's `cleanup`, answered by the batch's end
//! (`crate::plain_batch`) where the batch reads the system's gauges: the
//! B2BUA is shared by every cell of the batch, so only the batch reads its
//! gauge as a fact. A batch reading none leaves the cell no `cleanup` line.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use pivot_interpreter::{Injector, LaneEvents};
use pivot_schema::bundle::RunConfig;
use scenario_harness::egress::{ApiCall, Way};
use scenario_harness::Agent;

use crate::batch::Host;
use crate::hosted::{HostedCell, HostedRun, HostedSystem, Wire};
use crate::lanes::multiplexed::Multiplexed;
use crate::lanes::{recorded, Ran};
use crate::plain::{CLEANUP, GATES};
use crate::plain_batch::PlainBatch;
use crate::verifications::Standing;
use crate::{audit, verdict, verifications, Cleaned, Failure, RunSummary};

/// The header a dial carries its b-leg's destination in.
pub const DESTINATION_HEADER: &str = "X-Api-Call";

/// The `X-Api-Call` value pinning a call's b-leg to `egress`, reached the way `way` states
/// where it is on connections.
pub fn destination_of(egress: SocketAddr, way: Option<&Way>) -> String {
    let pin = match way {
        Some(way) => ApiCall::pin_over(egress, way.clone()),
        None => ApiCall::pin(egress.ip().to_string(), egress.port()),
    };
    pin.to_header()
}

/// The plain system behind a hosted lane, for the cells of one batch.
pub struct PlainHosted<'a> {
    pub host: &'a Host<PlainBatch>,
    /// The cell's run-spec path, as its protocol lines name it.
    pub spec: &'a str,
    /// Where the cell's bundle is written.
    pub out_dir: &'a std::path::Path,
    /// Whether the system routes each call itself: no dial is pinned.
    pub routes_itself: bool,
}

impl HostedSystem for PlainHosted<'_> {
    fn direct<'a>(&'a self, cell: &HostedCell<'a>) -> Result<Box<dyn HostedRun + 'a>, Failure> {
        self.host.minted(self.out_dir, cell.seeds);
        Ok(Box::new(PlainHostedRun {
            host: self.host,
            spec: self.spec,
            out_dir: self.out_dir,
            pins: pins_of(cell),
            routes_itself: self.routes_itself,
        }))
    }
}

/// One cell of the plain hosted system.
struct PlainHostedRun<'a> {
    host: &'a Host<PlainBatch>,
    spec: &'a str,
    out_dir: &'a std::path::Path,
    /// Call id → the `X-Api-Call` value its dial carries.
    pins: BTreeMap<String, String>,
    routes_itself: bool,
}

/// Call id → where its b-leg goes: the cell's egress, and for a call the egress
/// endpoint places itself, the endpoint it dials.
fn pins_of(cell: &HostedCell<'_>) -> BTreeMap<String, String> {
    let parties = cell.lane.multiplexed.and_then(Multiplexed::parties);
    let document = &cell.case.document;
    let endpoint_of = |leg_id: &str| {
        let leg = document.legs.iter().find(|leg| leg.id == leg_id)?;
        let actor = document.actors.iter().find(|actor| actor.id == leg.actor)?;
        Some(actor.endpoint.as_str())
    };
    let pin = |call: &pivot_schema::call::Call| {
        let is_from_egress = endpoint_of(&call.caller_leg) == Some(cell.lane.egress_endpoint);
        let dialled = call.attempts.first().filter(|_| is_from_egress);
        let dialled = dialled.and_then(|attempt| cell.addrs.get(endpoint_of(&attempt.leg)?));
        let to = dialled.copied().unwrap_or(cell.egress);
        let way = parties.and_then(|parties| parties.way_to(to));
        (call.id.clone(), destination_of(to, way))
    };
    document.calls.iter().map(pin).collect()
}

impl HostedRun for PlainHostedRun<'_> {
    /// Every call of the document dials with its b-leg pinned ([`pins_of`]), unless the system routes each call itself.
    fn directed(&mut self, config: RunConfig) -> (RunConfig, Option<LaneEvents>) {
        if self.routes_itself {
            return (config, None);
        }
        let config = self.pins.iter().fold(config, |config, (call, to)| {
            config.with_call_header(call, DESTINATION_HEADER, to.clone())
        });
        (config, None)
    }

    /// A system that routes each call itself may send from any address.
    fn sends_from_its_sides(&self) -> bool {
        !self.routes_itself
    }

    /// Each `inject` is asked of the harness on the batch's lines.
    fn injector(&self) -> Option<Arc<dyn Injector>> {
        self.host.injects.injector(self.spec)
    }

    /// The cell's `settled` line on the batch's lines.
    fn settled(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.host.settled(self.spec)
    }

    fn reader(
        &self,
        _actors: &BTreeMap<String, Agent>,
    ) -> Result<Arc<dyn sip_message::SipParser + Send + Sync>, Failure> {
        Ok(Arc::new(sip_message::CustomParser::built()))
    }

    /// The verdict and the RFC audit over the endpoints' wire; `cleanup`
    /// pending until the batch's end answers it, where the batch reads the
    /// system's gauges, and no line where it reads none.
    fn finish(
        self: Box<Self>,
        ran: Ran,
        http_epoch_ms: i64,
        wire: Wire<'_>,
    ) -> Result<RunSummary, Failure> {
        let PlainHostedRun { host, out_dir, .. } = *self;
        let outcome = recorded(out_dir, ran, Vec::new())?;
        host.finished(out_dir, http_epoch_ms);
        let rfc = wire.audit(outcome.recording.legs());
        audit::record(out_dir, &rfc)?;
        let verdict = outcome.verdict;
        verdict::write(out_dir, &verdict, &GATES)?;
        let standing: &[(&str, Standing)] =
            if host.reads_gauges() { &[(CLEANUP, Standing::Pending)] } else { &[] };
        verifications::declare(out_dir, &verdict, standing, &GATES)?;
        Ok(RunSummary {
            verdict: verdict.status,
            failures: verdict.failures.len(),
            cleanup: Ok(Cleaned::Checked),
            rfc,
            bundle: out_dir.to_path_buf(),
            outages: Vec::new(),
        })
    }
}
