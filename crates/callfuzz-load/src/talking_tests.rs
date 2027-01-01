//! The audio of a run's calls through the load driver, on a simulated
//! fabric under a paused clock: the system between the parties is the B2BUA,
//! which leaves their descriptions as they are, so their media crosses the
//! fabric from one to the other.

use std::sync::atomic::AtomicUsize;

use b2bua_harness::{settle_until, B2buaSut};
use layer_harness::TransportKind;
use loadgen::outcome::OutcomeSink;
use loadgen::{
    CallConfig, CallTuning, Correlation, Driver, DriverCfg, EgressPolicy, EndpointSpec, MixEntry,
    MuxCore, MuxTransport, Reporter, ReporterCfg, Role,
};
use pivot_replay::media::report::MediaReport;
use scenario_harness::faulty_relay::{faulty, Fault};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::BindUdpOpts;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::*;
use crate::cells::Filter;

pub(super) const PLAIN: &str = "win=sole,xfer=none,early=none,then=bye,end=caller-bye,talk=short";

/// What a run left.
pub(super) struct Ran {
    pub(super) dir: PathBuf,
    pub(super) lines: Vec<Line>,
    sink: Arc<OutcomeSink>,
}

impl Ran {
    pub(super) fn clauses(&self) -> Vec<Vec<&str>> {
        self.lines
            .iter()
            .map(|line| line.findings.iter().map(|f| f.clause.as_str()).collect())
            .collect()
    }
}

fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Four plain calls started within 400 ms, their media crossing `fault`,
/// the ports `taken` another's, in a directory that is not there yet.
async fn run(name: &str, fault: impl Fault, taken: &[u16]) -> Ran {
    run_of(name, (PLAIN, SrtpEnds::default()), Arc::new(fault), taken).await
}

/// [`run`] over the cells `filter` keeps, the media of the parties `srtp`
/// names SRTP.
pub(super) async fn run_of(
    name: &str,
    (filter, srtp): (&str, SrtpEnds),
    fault: Arc<dyn Fault>,
    taken: &[u16],
) -> Ran {
    const RECV: Duration = Duration::from_secs(20);
    let dir = std::env::temp_dir().join(format!("talking-{}-{name}", std::process::id()));
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let clock = Clock::test_at(0);
    let (kind, net) = (TransportKind::Fake, fabric.clone());
    let h = Harness::with_network_and_clock(name, net, clock.clone(), kind, RECV);
    h.disarm_cseq_gate();
    let sut = B2buaSut::route_all_with_refer("127.0.0.1", 6001)
        .tune(|config| config.relay_headers = vec!["X-Loadgen-Id".into()])
        .start(&h, "b2bua", "127.0.0.1:5060")
        .await;
    let mut held = Vec::new();
    for port in taken {
        held.push(fabric.bind_udp(BindUdpOpts::new(at(*port), 8)).await.unwrap());
    }

    let correlation = Correlation::header("X-Loadgen-Id");
    let callee = |port| EndpointSpec { addr: at(port), role: Role::Callee };
    let specs =
        vec![EndpointSpec { addr: at(6000), role: Role::Caller }, callee(6001), callee(6002)];
    let core = MuxCore::bind_on(&*fabric, specs, correlation.clone(), 256, 8, RECV, clock.clone());
    let transport = MuxTransport {
        core: core.await.unwrap(),
        uac_addr: at(6000),
        uas_addr: at(6001),
        refer_addr: at(6002),
        correlation,
        recv_timeout: RECV,
        clock,
    };
    let mut config = callfuzz::FuzzConfig { run_seed: 1, ..Default::default() };
    callfuzz::dims::TABLE.iter().for_each(|row| config.rates.set(row.dim, 0));
    let cells = Arc::new(Cells::new(&Filter::parse(filter).unwrap(), config).unwrap());
    let media = faulty(fabric.clone(), fault);
    let talking = Talking::new(cells.clone(), JudgedBy::Packets, media, &dir).unwrap();
    let talking = talking.secured(srtp);
    let sink = Arc::new(OutcomeSink::in_memory(name, "loadgen", "main"));
    let reporter = Reporter::new(ReporterCfg { sample_cap: 1, background_record_every: 1 });
    let mix: Vec<MixEntry> = vec![(cells as _, 1.0).into()];
    Driver::new(placed(sut.addr), mix, Arc::new(reporter), Arc::new(transport))
        .with_outcomes(sink.clone())
        .with_beside(Arc::new(talking))
        .run()
        .await;
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    drop(held);
    let text = std::fs::read_to_string(dir.join(AUDIO)).unwrap();
    let lines = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    Ran { dir, lines, sink }
}

/// Four calls in a second.
fn placed(via: SocketAddr) -> DriverCfg {
    let call = CallConfig {
        via,
        egress: EgressPolicy::Transparent,
        options_hold: Duration::ZERO,
        options_cadence: Duration::from_secs(1),
        ring_delay: Duration::from_millis(100),
        talk_time: Duration::ZERO,
        reinvite_gap: Duration::from_millis(1_200),
        long_hold: Duration::ZERO,
        teardown_quiesce: Duration::from_millis(200),
        final_wait: None,
    };
    DriverCfg {
        cps: 4.0,
        duration: Duration::from_secs(1),
        max_in_flight: 16,
        seed: 7,
        call,
        default_tuning: CallTuning::default(),
        tuning: Default::default(),
        overload_reject: None,
    }
}

/// The callee's first port in the block of a call no party of which moves.
const CALLEE_AT: u16 = 4;

pub(super) struct Sound;
impl Fault for Sound {}

/// Keeps what is sent the callee of the first call, past its tenth datagram.
struct Deafens(AtomicUsize);
impl Fault for Deafens {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let kept =
            dst.port() == FIRST_PORT + CALLEE_AT && self.0.fetch_add(1, Ordering::Relaxed) >= 10;
        (!kept).then_some(dst)
    }
}

/// Calls that go on at once each hear their own, on ports of their own.
#[tokio::test(start_paused = true)]
async fn the_calls_of_a_run_talk_at_once() {
    let ran = run("sound", Sound, &[]).await;
    assert_eq!(ran.clauses(), [[""; 0]; 4], "{:?}", ran.lines);
    assert!(ran.lines.iter().all(|line| line.talked && line.unverified.is_empty()));
    assert!(!ran.dir.join(REPORTS).exists(), "no call failed");
    assert_eq!(ran.sink.generator_failures_total(), 0);
    std::fs::remove_dir_all(&ran.dir).unwrap();
}

/// The call that lost its audio fails alone, its figures kept.
#[tokio::test(start_paused = true)]
async fn a_call_whose_callee_goes_deaf_fails_alone() {
    let ran = run("deaf", Deafens(AtomicUsize::new(0)), &[]).await;
    let mut clauses = ran.clauses();
    clauses.sort();
    assert_eq!(clauses, [vec![], vec![], vec![], vec!["media-lost"]], "{:?}", ran.lines);
    let mut reports = std::fs::read_dir(ran.dir.join(REPORTS)).unwrap();
    let report = std::fs::read_to_string(reports.next().unwrap().unwrap().path()).unwrap();
    let report: MediaReport = serde_json::from_str(&report).unwrap();
    assert!(report.figures.streams.iter().any(|s| s.missed_ms() > 500), "{report:?}");
    assert!(reports.next().is_none());
    std::fs::remove_dir_all(&ran.dir).unwrap();
}

/// A port another holds is the generator's failure, never a finding.
#[tokio::test(start_paused = true)]
async fn a_call_whose_port_is_taken_is_not_placed() {
    let ran = run("taken", Sound, &[FIRST_PORT + BLOCK]).await;
    assert_eq!(ran.sink.generator_failures_total(), 1);
    assert_eq!(ran.clauses(), [[""; 0]; 3], "{:?}", ran.lines);
    std::fs::remove_dir_all(&ran.dir).unwrap();
}
