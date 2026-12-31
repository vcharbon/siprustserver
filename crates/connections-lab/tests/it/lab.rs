//! The lab on loopback: its proxy and worker as the processes they are, and the load
//! generator run as its command line does.

use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use connections_lab::certificates;
use loadgen::app::Shipped;
use serde_json::Value;
use sip_clock::Clock;

const NAMES: [&str; 5] = ["sip1.example", "sip2.example", "alice", "bob", "charlie"];

/// An address of `ip` no socket holds.
pub fn free(ip: &str) -> SocketAddr {
    let held = std::net::TcpListener::bind(format!("{ip}:0")).expect("a port");
    held.local_addr().expect("its address")
}

pub fn clock() -> Clock {
    #[expect(clippy::disallowed_methods, reason = "real sockets, certificates dated from now")]
    Clock::system()
}

/// A process of the lab, killed as it is let go.
pub struct Process(Child);

impl Process {
    fn start(verb: &str, environment: &[(&str, String)]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_connections-lab"));
        let command = command.arg(verb).env_clear().env("RUST_LOG", "warn").stdout(Stdio::null());
        for (name, value) in environment {
            command.env(name, value);
        }
        Self(command.spawn().expect("starts"))
    }

    /// Kills it with no word to anybody.
    pub fn kill(&mut self) {
        self.0.kill().expect("killed");
        self.0.wait().expect("gone");
    }

    /// Asks it to stop, as a pod is asked, and waits until it has.
    pub async fn stop(&mut self) {
        let pid = self.0.id().to_string();
        let asked = Command::new("kill").args(["-TERM", &pid]).status().expect("kill runs");
        assert!(asked.success());
        let gone = async {
            while self.is_up() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(15), gone).await.expect("it stops");
    }

    pub fn is_up(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Where everybody is, on addresses of `127.0.<net>.0/24` alone.
pub struct Lab {
    pub dir: PathBuf,
    transport: &'static str,
    /// The address the worker sends to, of the proxy that serves.
    inside: SocketAddr,
    links_from: [SocketAddr; 2],
    outsides: [SocketAddr; 2],
    worker: SocketAddr,
    probes: [SocketAddr; 4],
    /// Alice, bob and charlie: one address, a port after the other.
    parties: [SocketAddr; 3],
}

impl Lab {
    pub fn over(transport: &'static str, net: u8) -> Self {
        let at = |host: u8| free(&format!("127.0.{net}.{host}"));
        let alice = at(21);
        let dir = std::env::temp_dir().join(format!("lab-{net}-{}", std::process::id()));
        certificates::write(&dir, &NAMES.map(String::from), &clock()).expect("certificates");
        Self {
            dir,
            transport,
            inside: at(10),
            links_from: [at(1), at(2)],
            outsides: [at(11), at(12)],
            worker: at(3),
            probes: [at(4), at(5), at(6), at(7)],
            parties: [0, 1, 2].map(|after| SocketAddr::new(alice.ip(), alice.port() + after)),
        }
    }

    fn shared(&self) -> Vec<(&'static str, String)> {
        let ([sip1, sip2], over) = (self.outsides, self.transport);
        let outsides = format!("sip1=sip1.example@{sip1}/{over},sip2=sip2.example@{sip2}/{over}");
        vec![("LAB_OUTSIDE", outsides), ("LAB_TLS_DIR", self.dir.display().to_string())]
    }

    /// The `index`th proxy, which takes the inside address and both outside ones: they are
    /// one proxy's at a time.
    pub fn proxy(&self, index: usize) -> Process {
        let mut environment = self.shared();
        environment.extend([
            ("LAB_LINKS_FROM", self.links_from[index].ip().to_string()),
            ("PROXY_LISTEN", self.inside.to_string()),
            ("PROXY_METRICS", self.probes[index].to_string()),
            ("PROXY_DEBUG", "127.0.0.1:0".to_string()),
            ("PROXY_WORKERS", format!("w0@{}", self.worker)),
            ("PROXY_HMAC_KEY", "0123456789abcdef0123456789abcdef".to_string()),
        ]);
        Process::start("proxy", &environment)
    }

    pub fn worker(&self) -> Process {
        let [first, second] = self.links_from;
        let mut environment = self.shared();
        environment.extend([
            ("LAB_PROXIES", format!("{},{}", first.ip(), second.ip())),
            ("B2BUA_LISTEN", self.worker.to_string()),
            ("B2BUA_ADVERTISE", self.worker.to_string()),
            ("B2BUA_MODE", "proxied".to_string()),
            ("B2BUA_OUTBOUND_PROXY", self.inside.to_string()),
            ("B2BUA_CONTACT_ADDRESS", self.inside.to_string()),
            ("LAB_CALLEE_PORT_AFTER", "1".to_string()),
            ("B2BUA_METRICS", self.probes[2].to_string()),
            ("B2BUA_RELAY_HEADERS", "X-Loadgen-Id".to_string()),
        ]);
        Process::start("worker", &environment)
    }

    /// Runs the generator, `flags` beside those that place it here.
    pub async fn generated(&self, flags: &[&str]) -> Report {
        let ([alice, bob, charlie], [sip1, sip2]) = (self.parties, self.outsides);
        let endpoints = serde_json::json!({
            "infraShape": "connections-lab",
            "recvTimeoutMs": 12_000,
            "roles": {"alice": alice, "bob": bob, "charlie": charlie, "lb": sip1},
        });
        let (file, out) = (self.dir.join("endpoints.json"), self.dir.join("report"));
        std::fs::write(&file, endpoints.to_string()).expect("written");
        let placed = format!(
            "loadgen --endpoint-config {} --out-dir {} --metrics-addr {} --transport {} \
             --tls-dir {} --outside sip1.example@{sip1} --outside sip2.example@{sip2} \
             --options-hold 1 --options-cadence 1 --sample-cap 3 --background-record-every 8",
            file.display(),
            out.display(),
            self.probes[3],
            self.transport,
            self.dir.display(),
        );
        let line = placed.split_whitespace().chain(flags.iter().copied());
        let (none, args) = loadgen::app::parse_from(&Shipped, line).expect("the flags read");
        loadgen::app::run(&Shipped, &none, args).await.expect("runs");
        let read = |name: &str| std::fs::read_to_string(out.join(name)).expect("a report");
        let lines = |name: &str| json_lines(&read(name));
        Report {
            calls: lines("call-outcomes.jsonl"),
            connections: lines(loadgen::app::CONNECTIONS_FILE),
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub struct Report {
    pub calls: Vec<Value>,
    pub connections: Vec<Value>,
}

impl Report {
    /// When and how each connection the parties opened ended.
    pub fn own_ends(&self) -> Vec<(i64, &str)> {
        let own = self.connections.iter().filter(|event| event["isOwn"] == true);
        own.filter_map(|event| Some((event["atMs"].as_i64()?, event["happened"].as_str()?)))
            .filter(|(_, happened)| *happened != "opened")
            .collect()
    }

    /// The connections the parties opened within `span`, and how many of theirs ended.
    pub fn own_connections(&self, span: RangeInclusive<i64>) -> (usize, usize) {
        let is_in = |event: &&Value| event["atMs"].as_i64().is_some_and(|at| span.contains(&at));
        let own = self.connections.iter().filter(|event| event["isOwn"] == true).filter(is_in);
        let (opened, ended): (Vec<_>, Vec<_>) = own.partition(|e| e["happened"] == "opened");
        (opened.len(), ended.len())
    }
}

/// The JSON values of `text`, one a line.
pub fn json_lines(text: &str) -> Vec<Value> {
    text.lines().map(|line| serde_json::from_str(line).expect("JSON")).collect()
}

/// Resolves once `at` is served, whoever serves it.
pub async fn served(lab: &Lab) {
    let up = async {
        while tokio::net::TcpStream::connect(lab.outsides[1]).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), up).await.expect("the proxy is up");
}
