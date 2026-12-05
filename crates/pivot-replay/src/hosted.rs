//! The hosted lane: a SUT in its own process, on real UDP and a real
//! clock, one cell of the batch process that serves the SUT's backend double
//! (`crate::batch`). The lane owns what every hosted cell does alike: the
//! datagram preflight, the cell's own runtime, the endpoints bound on real
//! sockets with ids seeded from the batch seed and the cell's ordinal, the
//! URI composer and the identities, the run configuration, and the
//! interpreter's run under `catch_unwind`. A SUT taking SIP from each side at
//! an address of its own has each leg's requests sent to its side and the
//! source of each request it sent checked (`crate::lanes::sides`,
//! `crate::lanes::sources`). The product's registered system
//! ([`HostedSystem`]) directs the cell (its decisions, its run configuration,
//! its lane events) and owns the cell's end ([`HostedRun::finish`]).
//!
//! Endpoints bind BEFORE the system is told anything: a run-spec's port `0`
//! is placed by the OS, and the address a decision hands the SUT as where the
//! b-leg is dialled has to be the one the endpoint actually holds.
//!
//! The settle oracle reads no `active_calls`, because the SUT is SHARED: the
//! gauge counts every cell in flight, so "is this call reaped" is a question
//! only the batch can ask.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pivot_interpreter::{Booking, DialogIdentity, Injector, Lane, LaneEvents, Window};
use pivot_schema::bundle::{ClockMode, RecordedMessage, RunConfig, RunRfcAudit};
use scenario_harness::{Agent, AgentBinder};
use sip_clock::Clock;

use crate::compose::LaneComposer;
use crate::lanes::bind::Bound;
use crate::lanes::correlated::{keys_of, CellParts, Stamps};
use crate::lanes::multiplexed::{CellBind, Multiplexed};
use crate::lanes::preflight::carries_full_datagrams;
use crate::lanes::sides::Sides;
use crate::lanes::sources;
use crate::lanes::{actors_on_endpoints, booking, panic_text, seed, Ran};
use crate::media::director::Director;
use crate::numbers::lane_numbers;
use crate::spec::{AudioKeeping, KeepAudio, MediaJudging, MediaReplay, RunOverlay, SdpPlane};
use crate::sut::HostedSut;
use crate::{audit, cancellation, run_config, sut_join, Case, Failure, RunSummary};

/// How long a hosted cell's endpoint transactions wait on the wire.
const ENDPOINT_TIMEOUT: Duration = Duration::from_secs(40);

/// How long a leg the batch's multiplexer declares for a cell waits for its
/// first INVITE at the least: one endpoint transaction's wait on the wire.
pub const PENDING: Duration = ENDPOINT_TIMEOUT;

/// Unix milliseconds, the clock a backend double's record stamps its rows with.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// What the run-spec states of a hosted-lane cell.
pub struct HostedLane<'a> {
    /// The lane name the bundle states.
    pub name: &'a str,
    /// Where the bundle is written.
    pub out_dir: &'a Path,
    pub overlay: &'a RunOverlay,
    /// Where the SUT takes SIP from the caller's side: on this host, or on
    /// another host, which the lane exchanges calls with but does not run.
    pub ingress: SocketAddr,
    /// Where the SUT takes SIP from the called side, where that is another
    /// address than `ingress` (`crate::lanes::sides`).
    pub called_side: Option<SocketAddr>,
    /// Where the SUT publishes Prometheus text, where it publishes any: a
    /// document's observables are read there.
    pub metrics: Option<SocketAddr>,
    /// The `endpoints[].id` whose bound socket the system's egress targets.
    pub egress_endpoint: &'a str,
    /// What the scripted peers do to the SDP they send.
    pub sdp: SdpPlane,
    /// The port book's base, read only under [`SdpPlane::Rewrite`].
    pub rtp_base: u16,
    /// What the endpoints do with media (`crate::media`).
    pub media_replay: MediaReplay,
    /// What a shape-mode cell keeps of what its listeners heard
    /// (`crate::media::keep`).
    pub audio: AudioKeeping,
    /// Which model judges a shape-mode cell's media.
    pub judging: MediaJudging,
    /// The domain and trunk a tier-2 position composes into a URI with.
    pub domain: &'a str,
    pub trunk: &'a str,
    /// The batch's multiplexer, on a lane whose cells share its fixed called
    /// addresses (`crate::lanes::multiplexed`); `None` on any other lane,
    /// whose cells bind every endpoint on a socket of their own.
    pub multiplexed: Option<&'a Multiplexed>,
}

impl HostedLane<'_> {
    /// The two sides of a SUT taking SIP from each at an address of its own,
    /// for `case`; none where it takes both at its ingress.
    pub fn sides(&self, case: &Case) -> Result<Option<Sides>, Failure> {
        self.called_side.map(|called| Sides::of(&case.document, self.ingress, called)).transpose()
    }

    /// Every address the SUT takes SIP at.
    fn sut_hosts(&self) -> Vec<std::net::IpAddr> {
        std::iter::once(self.ingress).chain(self.called_side).map(|side| side.ip()).collect()
    }

    /// The media booking the cell's peers send under: none under
    /// [`SdpPlane::Verbatim`], the `egress` address and the port book from
    /// `rtp_base` under [`SdpPlane::Rewrite`].
    pub fn media(&self, egress: SocketAddr) -> Booking {
        booking(self.sdp, &egress.ip().to_string(), self.rtp_base)
    }
}

/// One cell of a hosted lane, as the lane hands it to the registered system.
pub struct HostedCell<'a> {
    pub case: &'a Case,
    pub lane: &'a HostedLane<'a>,
    /// Where the system dials the cell's b-leg (`Bound::egress_addr`).
    pub egress: SocketAddr,
    /// Every endpoint's bound socket, by endpoint id.
    pub addrs: &'a BTreeMap<String, SocketAddr>,
    /// The identity nonce the cell's dialog identities are minted under.
    pub nonce: &'a str,
    /// The dialog identity each call of the document is placed under, in
    /// document order (`crate::sut_join::minted`).
    pub seeds: &'a [DialogIdentity],
    /// How a tier-2 position becomes a URI on this lane.
    pub composer: &'a LaneComposer,
}

/// A product's system behind a hosted lane: directs each cell before it runs.
pub trait HostedSystem {
    /// The cell's run, once the system was told what the cell places: what
    /// it decides for the cell is served from here on.
    fn direct<'a>(&'a self, cell: &HostedCell<'a>) -> Result<Box<dyn HostedRun + 'a>, Failure>;
}

/// The run of one hosted-lane cell: what the lane leaves to the system before
/// and after the interpreter's run.
pub trait HostedRun {
    /// The run configuration the cell runs under, from the lane's, and the
    /// lane events the system reports, where it reports any.
    fn directed(&mut self, config: RunConfig) -> (RunConfig, Option<LaneEvents>);

    /// What performs the cell's `inject` nodes, where the system performs
    /// any; none by default, where an `inject` fails the cell as
    /// `injector-missing`.
    fn injector(&self) -> Option<Arc<dyn Injector>> {
        None
    }

    /// What is told the instant the cell settled, on a lane whose cells hold
    /// a window past it (`pivot_interpreter::Window::opened`); none by
    /// default.
    fn settled(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        None
    }

    /// How the run reads its parties' recording, stated to every agent in
    /// `actors` as well.
    fn reader(
        &self,
        actors: &BTreeMap<String, Agent>,
    ) -> Result<Arc<dyn sip_message::SipParser + Send + Sync>, Failure>;

    /// The cell's end, once the interpreter ran (`ran`): the bundle's records,
    /// the RFC audit over `wire`, the system's gates and verifications.
    /// `http_epoch_ms` is the Unix clock reading the run's recording counts
    /// from.
    fn finish(
        self: Box<Self>,
        ran: Ran,
        http_epoch_ms: i64,
        wire: Wire<'_>,
    ) -> Result<RunSummary, Failure>;
}

/// The wire the cell's endpoints recorded, for its RFC audit.
pub struct Wire<'a> {
    binder: &'a AgentBinder,
    case: &'a Case,
    addrs: &'a BTreeMap<String, SocketAddr>,
}

impl Wire<'_> {
    /// The suite over the endpoints' recorded wire, `legs` the run's
    /// recording by leg; the gating subset is what the load driver gates on
    /// (no waivers: a replay declares none).
    pub fn audit(&self, legs: BTreeMap<String, Vec<RecordedMessage>>) -> RunRfcAudit {
        let statements = cancellation::Statements::of(&self.case.document, legs);
        match self.binder.rfc_audit() {
            Some((all, entries)) => audit::audited(
                &all,
                &self.binder.rfc_findings(&[]).findings,
                &entries,
                &audit::actors(
                    &self.case.document.endpoints,
                    &[&self.case.endpoint_addrs, self.addrs],
                ),
                &statements,
            ),
            None => RunRfcAudit::NotAudited { reason: "the lane's binder recorded no wire".into() },
        }
    }
}

/// Runs `case` as the `ordinal`-th cell of the batch seeded `batch_seed` on
/// `lane`, against `system`, under `catch_unwind`: a panic anywhere in it is
/// `Failure::Panicked`, the batch's other cells untouched.
pub fn run(
    lane: &HostedLane<'_>,
    case: &Case,
    batch_seed: u64,
    ordinal: u64,
    system: &dyn HostedSystem,
) -> Result<RunSummary, Failure> {
    catch_unwind(AssertUnwindSafe(|| body(lane, case, batch_seed, ordinal, system)))
        .map_err(|panic| Failure::Panicked(panic_text(panic.as_ref())))?
}

fn body(
    lane: &HostedLane<'_>,
    case: &Case,
    batch_seed: u64,
    ordinal: u64,
    system: &dyn HostedSystem,
) -> Result<RunSummary, Failure> {
    carries_full_datagrams(&case.endpoint_addrs, &lane.sut_hosts())?;
    let sides = lane.sides(case)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Failure::Environment(format!("build runtime: {e}")))?;
    let clock = Clock::system();
    let ids = (batch_seed ^ ordinal).max(1);
    let nonce = seed::cell_nonce(batch_seed, ordinal);
    let (numbers, identities) = lane_numbers(&case.plan, lane.overlay.identities.clone());
    let seeds = sut_join::minted(&case.document, &nonce);
    let (binder, mut bound, stamps) = match lane.multiplexed {
        None => {
            let binder = AgentBinder::real(clock.clone(), ENDPOINT_TIMEOUT, true);
            binder.seed_ids(ids);
            let bound: Bound = rt.block_on(crate::lanes::bind::endpoints(&binder, case));
            (binder, bound, BTreeMap::new())
        }
        Some(multiplexed) => {
            let parts = CellParts {
                case,
                numbers: &numbers,
                identities: &identities,
                seeds: &seeds,
                nonce: &nonce,
                trunk: lane.trunk,
            };
            bind_multiplexed(multiplexed, &rt, &parts, ids, clock.clone())?
        }
    };
    let egress = bound.egress_addr(lane.egress_endpoint, case.no_dial())?;
    let agents = actors_on_endpoints(case, &bound.agents)?;
    let addrs = bound.addrs.clone();
    crate::media::report::clear(lane.out_dir)?;
    crate::media::keep::clear(lane.out_dir)?;
    let director = match lane.media_replay {
        MediaReplay::None => None,
        MediaReplay::Shape => {
            Some(rt.block_on(shape_endpoints(lane, case, &binder, &bound, clock))?)
        }
    };
    let media = match &director {
        Some(director) => director.booking(&egress.ip().to_string()),
        None => lane.media(egress),
    };
    let composer = LaneComposer {
        ingress: lane.ingress,
        domain: lane.domain.to_string(),
        numbers,
        trunk: lane.trunk.to_string(),
    };
    let cell = HostedCell {
        case,
        lane,
        egress,
        addrs: &addrs,
        nonce: &nonce,
        seeds: &seeds,
        composer: &composer,
    };
    let mut run = system.direct(&cell)?;
    let config =
        run_config(lane.name, ClockMode::Real, lane.ingress.to_string(), lane.overlay, identities)
            .with_identity_nonce(nonce.clone());
    let config = stamps
        .into_iter()
        .fold(config, |config, (call, (name, value))| config.with_call_header(call, name, value));
    let (config, events) = run.directed(config);
    let lane_cfg = Lane {
        reader: run.reader(&agents)?,
        agents,
        route_target: lane.ingress,
        leg_route_targets: sides
            .as_ref()
            .map(|sides| sides.leg_route_targets(&case.document))
            .unwrap_or_default(),
        media,
        base_dir: case.base_dir.clone(),
        composer: &composer,
        events,
        injector: run.injector(),
        tap: director.as_ref().map(Director::tap),
        window: match lane.multiplexed {
            Some(multiplexed) => Window { span: multiplexed.window(), opened: run.settled() },
            None => Window::NONE,
        },
    };
    let sut = HostedSut { metrics: lane.metrics };
    let http_epoch_ms = now_ms();
    let mut ran = catch_unwind(AssertUnwindSafe(|| {
        rt.block_on(pivot_interpreter::replay(
            case.document.clone(),
            config,
            lane_cfg,
            &sut,
            lane.out_dir,
        ))
    }));
    bound.release(matches!(&ran, Ok(Ok(outcome)) if outcome.verdict.passed()));
    if let Some(director) = director {
        let runs = rt.block_on(director.finish());
        if let Ok(Ok(outcome)) = &mut ran {
            judge_media(lane, &binder, &runs, case, &mut outcome.verdict);
        }
    }
    if let (Some(sides), Ok(Ok(outcome))) = (&sides, &mut ran) {
        let ladders = outcome.recording.legs();
        let recorded = sources::arrivals(&ladders);
        sources::record(sides, &addrs, &binder.recorded_entries(), &recorded, &mut outcome.verdict);
    }
    let wire = Wire { binder: &binder, case, addrs: &addrs };
    run.finish(ran, http_epoch_ms, wire)
}

/// The cell of `parts` bound on `multiplexed`, in its turn on its keys, its
/// ids seeded from `ids` and its endpoints on `clock`; with the header each
/// of its calls' dials carries where its key rides one. A case placing a
/// call from a fixed called address is refused.
fn bind_multiplexed(
    multiplexed: &Multiplexed,
    rt: &tokio::runtime::Runtime,
    parts: &CellParts<'_>,
    ids: u64,
    clock: Clock,
) -> Result<(AgentBinder, Bound, Stamps), Failure> {
    let case = parts.case;
    if let Some(refused) = multiplexed.refusal(case) {
        return Err(refused);
    }
    let keys = keys_of(multiplexed.strategy(), multiplexed.correlation(), parts)?;
    let timing = &case.document.timing;
    let span = case.document.declared_span_ms().saturating_add(timing.settle_budget_ms);
    let cell = CellBind {
        case,
        keys: &keys,
        nonce: parts.nonce,
        pending_for: Duration::from_millis(span) + multiplexed.window() + ENDPOINT_TIMEOUT,
        seed: ids,
        clock,
        timeout: ENDPOINT_TIMEOUT,
    };
    let (binder, bound) = multiplexed.bind(rt, &cell)?;
    Ok((binder, bound, keys.stamps))
}

/// The shape-mode endpoints of `case`, one per leg, each on the IP of the
/// endpoint its leg's actor rides, bound through `binder` under `clock`.
/// Refused under the `verbatim` plane, where no description would name them.
async fn shape_endpoints(
    lane: &HostedLane<'_>,
    case: &Case,
    binder: &AgentBinder,
    bound: &Bound,
    clock: Clock,
) -> Result<Director, Failure> {
    if lane.sdp.is_verbatim() {
        return Err(Failure::Refused(format!(
            "{}: media `shape` needs the `rewrite` plane: under `verbatim` no description names \
             the endpoints that play it",
            lane.name
        )));
    }
    let document = &case.document;
    let endpoint_of: BTreeMap<&str, &str> =
        document.actors.iter().map(|a| (a.id.as_str(), a.endpoint.as_str())).collect();
    let ip_of = document
        .legs
        .iter()
        .filter_map(|leg| {
            let endpoint = endpoint_of.get(leg.actor.as_str())?;
            Some((leg.id.clone(), bound.addrs.get(*endpoint)?.ip()))
        })
        .collect();
    let plans = crate::media::plan::legs(document);
    let booked = pivot_interpreter::booked_streams(document, &case.base_dir);
    let taping = !lane.audio.level.is_none() || !lane.judging.by.is_packets();
    Director::bind(binder, plans, &ip_of, lane.rtp_base, &booked, clock, taping).await
}

/// The cell's media judged off `binder`'s recording: where the lane keeps
/// audio, what each listener heard written into the lane's bundle and named
/// in the report; `media.json` written there; each stream cut or lost past
/// the failing threshold a failure of `verdict`, and a file that cannot be
/// written one too.
fn judge_media(
    lane: &HostedLane<'_>,
    binder: &AgentBinder,
    runs: &[crate::media::director::LegRun],
    case: &Case,
    verdict: &mut pivot_interpreter::RunVerdict,
) {
    let out_dir = lane.out_dir;
    let trace = binder.media_trace();
    let negotiated = binder.negotiated_media();
    let (mut report, failures) = crate::media::report::judge(
        lane.media_replay,
        lane.judging,
        &trace,
        runs,
        negotiated,
        &case.document,
    );
    let kept = match lane.audio.level {
        KeepAudio::None => Ok(()),
        KeepAudio::Failing | KeepAudio::All => {
            crate::media::keep::keep(out_dir, &mut report, &trace, runs, lane.audio)
        }
    };
    if let Err(detail) = kept {
        verdict.fail(pivot_interpreter::Failure::RecordingFailed { detail });
    }
    if let Err(detail) = crate::media::report::write(out_dir, &report) {
        verdict.fail(pivot_interpreter::Failure::RecordingFailed { detail });
    }
    for failure in failures {
        verdict.fail(failure);
    }
}

#[cfg(test)]
#[path = "hosted_tests.rs"]
mod tests;
