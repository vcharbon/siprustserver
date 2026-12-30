//! The load generator's calls through the lab's own proxy and worker, on real loopback
//! sockets: both parties are on connections they opened to the two outside addresses.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use b2bua_runner_kit::{ConfigCheck, RunnerEnv};
use connections_lab::{certificates, proxy, worker};
use loadgen::connections::{ByAddress, Happened, OverConnections, SecuringOf, TlsParties};
use loadgen::{
    CallConfig, CallTuning, Correlation, Driver, DriverCfg, EgressPolicy, EndpointSpec, MixEntry,
    MuxCore, MuxTransport, Reporter, ReporterCfg, ResultClass, Role, ScenarioInputs, ShapeRegistry,
};
use sip_clock::Clock;
use sip_net::RealSignalingNetwork;
use sip_proxy_runner::config::ProxyConfig;
use tokio::time::sleep;

const NAMES: [&str; 5] = ["sip1.example", "sip2.example", "alice", "bob", "charlie"];
const RECV: Duration = Duration::from_secs(8);

/// An address of `ip` no socket holds.
fn free(ip: &str) -> SocketAddr {
    let held = std::net::TcpListener::bind(format!("{ip}:0")).expect("a port");
    held.local_addr().expect("its address")
}

fn clock() -> Clock {
    #[expect(clippy::disallowed_methods, reason = "real sockets, certificates dated from now")]
    Clock::system()
}

/// Where everybody is, on addresses of `127.0.<net>.0/24` alone.
struct Lab {
    tls: PathBuf,
    transport: &'static str,
    proxy: SocketAddr,
    outsides: [SocketAddr; 2],
    worker: SocketAddr,
    probes: [SocketAddr; 2],
    parties: [SocketAddr; 3],
}

impl Lab {
    fn over(transport: &'static str, net: u8) -> Self {
        let at = |host: u8| free(&format!("127.0.{net}.{host}"));
        let tls = std::env::temp_dir().join(format!("lab-{transport}-{}", std::process::id()));
        let names = NAMES.map(String::from);
        certificates::write(&tls, &names, &clock()).expect("writes the certificates");
        Self {
            tls,
            transport,
            proxy: at(1),
            outsides: [at(11), at(12)],
            worker: at(2),
            probes: [at(3), at(4)],
            parties: [at(21), at(22), at(23)],
        }
    }

    fn stated(&self, variable: &str) -> Option<String> {
        let [sip1, sip2] = self.outsides;
        let over = self.transport;
        let value = match variable {
            "LAB_OUTSIDE" => {
                format!("sip1=sip1.example@{sip1}/{over},sip2=sip2.example@{sip2}/{over}")
            }
            "LAB_TLS_DIR" => self.tls.display().to_string(),
            "LAB_LINKS_FROM" | "LAB_PROXIES" => self.proxy.ip().to_string(),
            "PROXY_LISTEN" | "B2BUA_OUTBOUND_PROXY" | "B2BUA_CONTACT_ADDRESS" => {
                self.proxy.to_string()
            }
            "PROXY_METRICS" => self.probes[0].to_string(),
            "PROXY_DEBUG" => "127.0.0.1:0".to_string(),
            "PROXY_WORKERS" => format!("w0@{}", self.worker),
            "PROXY_HMAC_KEY" => "0123456789abcdef0123456789abcdef".to_string(),
            "B2BUA_LISTEN" | "B2BUA_ADVERTISE" => self.worker.to_string(),
            "B2BUA_METRICS" => self.probes[1].to_string(),
            "B2BUA_MODE" => "proxied".to_string(),
            "B2BUA_RELAY_HEADERS" => "X-Loadgen-Id".to_string(),
            _ => return None,
        };
        Some(value)
    }

    fn securing(&self) -> SecuringOf {
        let [sip1, sip2] = self.outsides;
        if self.transport == "tcp" {
            return Arc::new(move |_| Ok(Arc::new(ByAddress::new(&[sip1, sip2])?)));
        }
        let outsides = [("sip1.example", sip1), ("sip2.example", sip2)];
        let outsides = outsides.map(|(name, at)| format!("{name}@{at}").parse().expect("reads"));
        let [alice, bob, charlie] = self.parties;
        let roles = [("alice", alice), ("bob", bob), ("charlie", charlie)];
        let parties = TlsParties::read(&self.tls, &roles, outsides.to_vec(), clock());
        let parties = parties.expect("reads the certificates");
        Arc::new(move |at| parties.securing(at))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(Path::new(&self.tls));
    }
}

/// `seconds` of calls of `shape`, and how each party's connections fared.
async fn calls_over(lab: &Lab, shape: &str, seconds: u64) -> (Arc<Reporter>, Arc<OverConnections>) {
    let clock = clock();
    let stated = |variable: &str| lab.stated(variable);
    let config = ProxyConfig::from_lookup(&stated, &|| None).expect("the environment reads");
    let faces = proxy::faces(&stated, &clock).expect("the outside faces");
    let proxy = tokio::spawn(sip_proxy_runner::serve::run(config, faces));

    let mut env = RunnerEnv::from_lookup(stated).expect("the environment reads");
    let connections = worker::behind(&mut env, &stated).expect("the homes");
    let base = env.bind_with("lab-worker", &connections).await.expect("bound");
    let [alice, bob, charlie] = lab.parties;
    let engine = worker::routing(&bob.ip().to_string(), bob.port(), "bob".to_string());
    let deps = base.deps(Arc::new(engine), None).await;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
    let _probes = base.spawn_probe_server(&core, None, None).await;

    let real = Arc::new(RealSignalingNetwork::new());
    let over = Arc::new(OverConnections::new(real, lab.securing(), clock.clone()));
    let correlation = Correlation::header("X-Loadgen-Id");
    let specs = vec![
        EndpointSpec { addr: alice, role: Role::Caller },
        EndpointSpec { addr: bob, role: Role::Callee },
        EndpointSpec { addr: charlie, role: Role::Callee },
    ];
    let mux = MuxCore::bind_on(&*over, specs, correlation.clone(), 256, 8, RECV, clock.clone());
    let mux = mux.await.expect("binds");
    let opened = || over.log().events().0.iter().filter(|e| e.happened == Happened::Opened).count();
    tokio::time::timeout(RECV, async {
        while opened() < 6 {
            sleep(Duration::from_millis(20)).await;
        }
        sleep(Duration::from_millis(1_500)).await;
    })
    .await
    .expect("each party on both addresses");

    let transport = Arc::new(MuxTransport {
        core: mux,
        uac_addr: alice,
        uas_addr: bob,
        refer_addr: charlie,
        correlation,
        recv_timeout: RECV,
        clock,
    });
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 3, background_record_every: 8 }));
    let inputs = ScenarioInputs { refer_key: "refer-allow-c".to_string() };
    let mix = MixEntry::by_id(&ShapeRegistry::with_defaults(), shape, &inputs, 1.0);
    let settings = DriverCfg {
        cps: 20.0,
        duration: Duration::from_secs(seconds),
        max_in_flight: 200,
        seed: 7,
        call: CallConfig {
            via: lab.outsides[0],
            egress: EgressPolicy::Transparent,
            options_hold: Duration::from_secs(1),
            options_cadence: Duration::from_secs(1),
            ring_delay: Duration::ZERO,
            talk_time: Duration::from_millis(100),
            reinvite_gap: Duration::from_millis(50),
            long_hold: Duration::from_secs(1),
            teardown_quiesce: Duration::from_millis(250),
            final_wait: None,
        },
        default_tuning: CallTuning::default(),
        tuning: Default::default(),
        overload_reject: None,
    };
    let mix = vec![mix.expect("a shape")];
    Driver::new(settings, mix, reporter.clone(), transport).run().await;
    assert!(!proxy.is_finished(), "the proxy serves to the end");
    proxy.abort();
    (reporter, over)
}

async fn every_call_is_whole(transport: &'static str, net: u8) {
    let lab = Lab::over(transport, net);
    let (reporter, over) = calls_over(&lab, "basic_call", 3).await;
    let (whole, all) = (reporter.count("basic_call", &ResultClass::Ok), reporter.total_calls());
    assert!(all >= 40, "{all} calls placed");
    assert_eq!(whole, all, "over {transport}:\n{}", reporter.render_prometheus());
    let (events, left_out) = over.log().events();
    let ended = events.iter().filter(|event| event.happened != Happened::Opened);
    assert_eq!((ended.count(), left_out), (0, 0), "no connection ended: {events:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn calls_over_tcp_are_whole() {
    every_call_is_whole("tcp", 71).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn calls_over_tls_are_whole() {
    every_call_is_whole("tls", 72).await;
}
