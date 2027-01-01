//! The simulated lane: one cell's system under test stood in process
//! ([`SimulatedSut`]) on a shared simulated fabric under a paused clock.
//! Virtual time, so compressible dwells cost nothing. The ids the lane mints
//! derive from the case's seed (`crate::lanes::seed`), so two runs of one
//! document mint the same ones. The lane owns the runtime, the clock, the
//! actors on the agents the system bound, the run configuration and the
//! interpreter's run; the system owns its stand and the cell's end. A system
//! taking SIP from each side at an address of its own has each leg's
//! requests sent to its side and the source of each request it sent checked
//! off its fabric's wire (`crate::lanes::sides`, `crate::lanes::sources`), as
//! on a hosted lane. A lane asking for shape-mode media has its endpoints play
//! it on the fabric through the system's media plane, under the paused clock,
//! and judged as a hosted lane's (`crate::lanes::media`).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use pivot_interpreter::Lane;
use pivot_schema::bundle::ClockMode;
use sip_clock::Clock;

use crate::lanes::media::MediaLane;
use crate::lanes::sides::Sides;
use crate::lanes::sources;
use crate::lanes::{actors_on_endpoints, booking, panic_text, seed};
use crate::media::director::Director;
use crate::media::unplayed::Unplayed;
use crate::register::{SimulatedCell, SimulatedSut, Stood};
use crate::spec::{AudioKeeping, MediaJudging, MediaReplay, RunOverlay, SdpPlane, SrtpEnds};
use crate::{run_config, Case, Failure, RunSummary};

/// What the run-spec states of a simulated-lane cell.
pub struct SimulatedLane<'a> {
    /// Where the bundle is written.
    pub out_dir: &'a Path,
    pub overlay: &'a RunOverlay,
    /// Where the lane states its system takes SIP from each side on the
    /// fabric (`crate::register::SimulatedCell::sides`).
    pub sides: (Option<SocketAddr>, Option<SocketAddr>),
    /// The `endpoints[].id` whose bound socket the system's egress targets.
    pub egress_endpoint: &'a str,
    /// What the scripted peers do to the SDP they send.
    pub sdp: SdpPlane,
    /// The port book's base, read only under [`SdpPlane::Rewrite`].
    pub rtp_base: u16,
    /// What the endpoints do with media: under `shape`, they play it on the
    /// fabric through the system's media plane
    /// (`crate::register::SimulatedRun::media`).
    pub media_replay: MediaReplay,
    /// What a shape-mode cell keeps of what its listeners heard.
    pub audio: AudioKeeping,
    /// Which model judges a shape-mode cell's media.
    pub judging: MediaJudging,
    /// The ends whose media is SRTP.
    pub srtp: SrtpEnds,
}

impl SimulatedLane<'_> {
    /// What the lane, named `name`, states of the media of the cell of
    /// `nonce`.
    fn media_lane<'n>(&'n self, name: &'n str, nonce: &'n str) -> MediaLane<'n> {
        MediaLane {
            name,
            out_dir: self.out_dir,
            sdp: self.sdp,
            rtp_base: self.rtp_base,
            replay: self.media_replay,
            audio: self.audio,
            judging: self.judging,
            srtp: &self.srtp,
            nonce,
        }
    }
}

/// The first port an endpoint stated at port 0 takes on the fabric.
pub const FIRST_PLACED_PORT: u16 = 5060;

/// Each endpoint of `case` stated at port 0 placed on the simulated fabric,
/// where no OS places a port: at the lowest port from [`FIRST_PLACED_PORT`]
/// up that no other endpoint of the case holds on its IP, in endpoint id
/// order, so two runs of one case place it alike.
pub fn place_on_fabric(case: &mut Case) {
    let mut held: std::collections::BTreeSet<SocketAddr> =
        case.endpoint_addrs.values().filter(|addr| addr.port() != 0).copied().collect();
    for addr in case.endpoint_addrs.values_mut().filter(|addr| addr.port() == 0) {
        let placed = (FIRST_PLACED_PORT..=u16::MAX)
            .map(|port| SocketAddr::new(addr.ip(), port))
            .find(|candidate| !held.contains(candidate));
        if let Some(placed) = placed {
            held.insert(placed);
            *addr = placed;
        }
    }
}

/// Runs `case` on the simulated lane against `sut`.
pub fn run(
    lane: &SimulatedLane<'_>,
    case: &Case,
    sut: &dyn SimulatedSut,
) -> Result<RunSummary, Failure> {
    let egress = case.egress_addr(lane.egress_endpoint)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .map_err(|e| Failure::Environment(format!("build runtime: {e}")))?;
    let seed = seed::seed_of(&case.document.case.id);
    let nonce = seed::cell_nonce(seed, 0);
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Failure::Environment(format!("read the wall clock: {e}")))?;
    let cell = SimulatedCell {
        case,
        out_dir: lane.out_dir,
        overlay: lane.overlay,
        sides: lane.sides,
        egress,
        seed,
        nonce: &nonce,
        start,
    };
    let body = catch_unwind(AssertUnwindSafe(|| {
        let _trace_ids = observe::trace_ids::seed_thread(seed);
        let clock = rt.block_on(async { Clock::test_at(sut.anchor_ms(start)) });
        let Stood { ingress, called_side, agents: by_endpoint, identities, composer, mut run } =
            rt.block_on(sut.stand(&cell, clock.clone()))?;
        let sides =
            called_side.map(|called| Sides::of(&case.document, ingress, called)).transpose()?;
        let agents = actors_on_endpoints(case, &by_endpoint)?;
        let config = run_config(
            sut.lane_name(),
            ClockMode::Virtual,
            ingress.to_string(),
            lane.overlay,
            identities,
        )
        .with_identity_nonce(nonce.clone());
        let (config, events) = run.directed(config);
        let media_lane = lane.media_lane(sut.lane_name(), &nonce);
        media_lane.clear()?;
        let director = match media_lane.replay.is_none() {
            true => None,
            false => {
                let plane = run.media().ok_or_else(|| {
                    Failure::Refused(format!(
                        "{}: the lane's system binds no media on its fabric: it plays none",
                        sut.lane_name()
                    ))
                })?;
                let addrs = &case.endpoint_addrs;
                rt.block_on(media_lane.endpoints(case, plane, addrs, clock.clone()))?
            }
        };
        let unplayed = media_lane.unplayed(case, &clock);
        let by_lane = booking(lane.sdp, &egress.ip().to_string(), lane.rtp_base);
        let media = match (&director, &unplayed) {
            (Some(director), _) => director.booking(&egress.ip().to_string()),
            (None, Some(unplayed)) => unplayed.booking(by_lane),
            (None, None) => by_lane,
        };
        let lane_cfg = Lane {
            reader: run.reader(&agents)?,
            agents,
            route_target: ingress,
            leg_route_targets: sides
                .as_ref()
                .map(|sides| sides.leg_route_targets(&case.document))
                .unwrap_or_default(),
            media,
            base_dir: case.base_dir.clone(),
            composer: &*composer,
            events,
            injector: None,
            tap: director.as_ref().map(Director::tap).or(unplayed.as_ref().map(Unplayed::tap)),
            window: pivot_interpreter::Window::NONE,
            hangup: Default::default(),
        };
        let http_epoch_ms = rt.block_on(async { clock.now_ms() });
        let mut ran = catch_unwind(AssertUnwindSafe(|| {
            rt.block_on(pivot_interpreter::replay(
                case.document.clone(),
                config,
                lane_cfg,
                &*run,
                lane.out_dir,
            ))
        }));
        if let Some(director) = director {
            let runs = rt.block_on(director.finish());
            if let (Some(plane), Ok(Ok(outcome))) = (run.media(), &mut ran) {
                media_lane.judge(plane, &runs, case, outcome);
            }
        }
        if let (Some(unplayed), Ok(Ok(outcome))) = (&unplayed, &mut ran) {
            unplayed.failures().into_iter().for_each(|failure| outcome.verdict.fail(failure));
        }
        if let (Some(sides), Ok(Ok(outcome))) = (&sides, &mut ran) {
            let ladders = outcome.recording.legs();
            let recorded = sources::arrivals(&ladders);
            let wire = run.wire();
            let (addrs, verdict) = (&case.endpoint_addrs, &mut outcome.verdict);
            sources::record(sides, addrs, &wire, &recorded, &BTreeSet::new(), verdict);
        }
        run.finish(&rt, ran, http_epoch_ms)
    }));
    body.map_err(|panic| Failure::Panicked(panic_text(panic.as_ref())))?
}
