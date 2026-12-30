//! The load generator's calls through the lab's own proxy and worker, on real loopback
//! sockets: both parties are on connections they opened to the two outside addresses.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use b2bua_runner_kit::{ConfigCheck, RunnerEnv};
use connections_lab::{certificates, proxy, worker};
use loadgen::app::{Shipped, CONNECTIONS_FILE, FINAL_METRICS_FILE};
use sip_clock::Clock;
use sip_proxy_runner::config::ProxyConfig;

const NAMES: [&str; 5] = ["sip1.example", "sip2.example", "alice", "bob", "charlie"];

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
    probes: [SocketAddr; 3],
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
            probes: [at(3), at(4), at(5)],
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
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(Path::new(&self.tls));
    }
}

/// The proxy and its worker, up.
struct Serving {
    proxy: tokio::task::JoinHandle<Result<i32, String>>,
    _worker: Arc<b2bua::B2buaCore>,
    _probes: Box<dyn std::any::Any + Send>,
}

async fn serving(lab: &Lab) -> Serving {
    let stated = |variable: &str| lab.stated(variable);
    let config = ProxyConfig::from_lookup(&stated, &|| None).expect("the environment reads");
    let faces = proxy::faces(&stated, &clock()).expect("the outside faces");
    let proxy = tokio::spawn(sip_proxy_runner::serve::run(config, faces));

    let mut env = RunnerEnv::from_lookup(stated).expect("the environment reads");
    let connections = worker::behind(&mut env, &stated).expect("the homes");
    let base = env.bind_with("lab-worker", &connections).await.expect("bound");
    let bob = lab.parties[1];
    let engine = worker::routing(&bob.ip().to_string(), bob.port(), "bob".to_string());
    let deps = base.deps(Arc::new(engine), None).await;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
    let probes = base.spawn_probe_server(&core, None, None).await;
    Serving { proxy, _worker: core, _probes: Box::new(probes) }
}

/// Runs the generator as its command line does, `flags` beside those that place it in
/// `lab`; its last counters.
async fn generated(lab: &Lab, flags: &[&str]) -> String {
    let [alice, bob, charlie] = lab.parties;
    let [sip1, sip2] = lab.outsides;
    let (dir, out) = (lab.tls.display(), lab.tls.join("report"));
    let endpoints = format!(
        r#"{{"infraShape":"connections-lab","recvTimeoutMs":8000,"roles":{{
            "alice":"{alice}","bob":"{bob}","charlie":"{charlie}","lb":"{sip1}"}}}}"#
    );
    let file = lab.tls.join("endpoints.json");
    std::fs::write(&file, endpoints).expect("written");
    let placed = format!(
        "loadgen --endpoint-config {} --out-dir {} --metrics-addr {} --transport {} \
         --tls-dir {dir} --outside sip1.example@{sip1} --outside sip2.example@{sip2} \
         --options-hold 1 --options-cadence 1 --sample-cap 3 --background-record-every 8",
        file.display(),
        out.display(),
        lab.probes[2],
        lab.transport,
    );
    let line = placed.split_whitespace().chain(flags.iter().copied());
    let (none, args) = loadgen::app::parse_from(&Shipped, line).expect("the flags read");
    loadgen::app::run(&Shipped, &none, args).await.expect("runs");
    std::fs::read_to_string(out.join(FINAL_METRICS_FILE)).expect("the counters")
}

/// The calls the counters `metrics` state, those that are whole first.
fn calls(metrics: &str) -> (u64, u64) {
    let rows = metrics.lines().filter(|row| row.starts_with("loadgen_calls_total{"));
    let counted = |row: &str| -> u64 {
        row.rsplit(' ').next().and_then(|count| count.parse().ok()).expect("a count")
    };
    let whole = rows.clone().filter(|row| row.contains("class=\"ok\"")).map(counted).sum();
    (whole, rows.map(counted).sum())
}

async fn every_call_is_whole(transport: &'static str, net: u8) {
    let lab = Lab::over(transport, net);
    let served = serving(&lab).await;
    let flags = ["--scenario", "basic_call=1", "--cps", "20", "--duration", "3"];
    let metrics = generated(&lab, &flags).await;
    let (whole, all) = calls(&metrics);
    assert!(all >= 40, "{all} calls placed");
    assert_eq!(whole, all, "over {transport}:\n{metrics}");
    let log = std::fs::read_to_string(lab.tls.join("report").join(CONNECTIONS_FILE));
    let log = log.expect("the connections");
    let opened = |line: &&str| line.contains("\"opened\"");
    let own = log.lines().filter(opened).filter(|line| line.contains("\"isOwn\":true")).count();
    let ended = log.lines().filter(|line| !opened(line)).count();
    assert_eq!((own, ended), (6, 0), "one each to either address, none ended:\n{log}");
    assert!(!served.proxy.is_finished(), "the proxy serves to the end");
    served.proxy.abort();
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
