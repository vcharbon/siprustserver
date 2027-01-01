//! A node of two homes on loopback, UDP and TLS, and its parties: the system between
//! parties of two transports, for the tests of the tools that play the parties.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua::B2buaCore;
use b2bua_runner_kit::{ConfigCheck, Connections, FurtherHome, RunnerBase, RunnerEnv};
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::stream::PeerName;
use sip_tls::{Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};

use crate::certificates;

/// The name the node's certificate is for.
pub const NAME: &str = "node.example";

/// More than a runtime can be busy: the generator's own work runs on the node's.
const NEVER_OVERLOADED: f64 = 1.1;

const PARTIES: [&str; 3] = ["alice", "bob", "charlie"];

/// An address of `ip` no socket holds.
pub fn free(ip: &str) -> SocketAddr {
    let held = std::net::TcpListener::bind(format!("{ip}:0")).expect("a port");
    held.local_addr().expect("its address")
}

pub fn clock() -> Clock {
    #[expect(clippy::disallowed_methods, reason = "real sockets, certificates dated from now")]
    Clock::system()
}

/// A party the node sends a call to, by its name where it is over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Callee {
    pub party: &'static str,
    pub over: Transport,
}

/// Where the node sends a call, by the home it comes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sends {
    pub from_udp: Callee,
    pub from_tls: Callee,
}

impl Sends {
    /// Every call to bob, over `transport`.
    pub fn to_bob(transport: Transport) -> Self {
        let bob = Callee { party: PARTIES[1], over: transport };
        Self { from_udp: bob, from_tls: bob }
    }
}

/// Where the node and the parties are.
pub struct Places {
    /// The certificates: `ca.pem`, and each name's `.pem` and `.key`.
    pub dir: PathBuf,
    /// The node's home over UDP and its home over TLS.
    pub udp: SocketAddr,
    pub tls: SocketAddr,
    /// What `tls`, the home of the trunks, speaks in place of TLS where it is TCP.
    pub trunks: Transport,
    /// A home over TCP beside them, where a party inside is on it.
    pub peers: Option<SocketAddr>,
    pub parties: [SocketAddr; 3],
    pub probes: [SocketAddr; 2],
}

impl Places {
    /// On addresses of `127.0.<net>.0/24` alone.
    pub fn on(net: u8) -> Self {
        let at = |host: u8| free(&format!("127.0.{net}.{host}"));
        let dir = std::env::temp_dir().join(format!("node-{net}-{}", std::process::id()));
        let names: Vec<String> =
            PARTIES.iter().chain([&NAME]).map(|name| name.to_string()).collect();
        certificates::write(&dir, &names, &clock()).expect("certificates");
        let [alice, bob, charlie] = [at(21), at(22), at(23)];
        let (parties, probes) = ([alice, bob, charlie], [at(3), at(4)]);
        let trunks = Transport::Tls;
        Self { dir, udp: at(1), tls: at(2), trunks, peers: None, parties, probes }
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.join(name)).expect("the lab's certificates")
    }

    /// What secures the home over TLS. It lets every party in, and with `connects_to_bob`
    /// keeps trying to have a connection of its own to that party.
    fn securing(&self, connects_to_bob: bool) -> Arc<Tls> {
        let authority = Authority::from_pem("lab", &self.read("ca.pem")).expect("reads");
        let own = OwnCertificate::from_pem(
            &self.read(&format!("{NAME}.pem")),
            &self.read(&format!("{NAME}.key")),
        );
        let named =
            |name: &str| PeerEntry { pattern: name.to_string(), authority: None, peer: None };
        let bob = Destination {
            place: self.parties[1].into(),
            server_name: PARTIES[1].to_string(),
            peer: PeerName::new(PARTIES[1]).expect("a peer name"),
            authorities: vec![authority.clone()],
            own: None,
            stay_connected: true,
        };
        let settings = TlsSettings {
            destinations: connects_to_bob.then_some(bob).into_iter().collect(),
            ..TlsSettings::new(
                own.expect("reads"),
                vec![NAME.to_string()],
                vec![authority],
                Arc::new(NamedPeers::new(PARTIES.map(named).to_vec())),
            )
        };
        Arc::new(Tls::new(&settings, clock()).expect("serves"))
    }

    /// The node, serving, its calls sent as `sends` says.
    pub async fn node(&self, sends: Sends, connects_to_bob: bool) -> (RunnerBase, Arc<B2buaCore>) {
        self.node_deciding(self.engine(sends), connects_to_bob).await
    }

    /// The node, serving, each of its calls sent where its own `X-Api-Call` says.
    pub async fn node_by_api_call(&self, connects_to_bob: bool) -> (RunnerBase, Arc<B2buaCore>) {
        let nowhere = ScriptedDecisionEngine::route_by_api_call("192.0.2.254", 9);
        self.node_deciding(nowhere, connects_to_bob).await
    }

    /// [`node`](Self::node), the media of every call crossing `relay`.
    #[cfg(feature = "media")]
    pub async fn node_relaying(
        &self,
        sends: Sends,
        relay: b2bua::anchor::MediaRelay,
    ) -> (RunnerBase, Arc<B2buaCore>) {
        let base = self.bound(false).await;
        let deps = base.deps(Arc::new(self.engine(sends)), None).await;
        let core = base.spawn_anchored(deps, Vec::new(), ConfigCheck::new(), Some(relay));
        (base, core.expect("spawned"))
    }

    async fn node_deciding(
        &self,
        engine: ScriptedDecisionEngine,
        connects_to_bob: bool,
    ) -> (RunnerBase, Arc<B2buaCore>) {
        let base = self.bound(connects_to_bob).await;
        let deps = base.deps(Arc::new(engine), None).await;
        let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
        (base, core)
    }

    /// The node's homes, bound.
    async fn bound(&self, connects_to_bob: bool) -> RunnerBase {
        let stated = |variable: &str| match variable {
            "B2BUA_LISTEN" | "B2BUA_ADVERTISE" => Some(self.udp.to_string()),
            "B2BUA_METRICS" => Some(self.probes[0].to_string()),
            "B2BUA_MODE" => Some("standalone".to_string()),
            "B2BUA_OVERLOAD_PANIC_ELU_THRESHOLD" => Some(NEVER_OVERLOADED.to_string()),
            _ => None,
        };
        let mut env = RunnerEnv::from_lookup(stated).expect("the environment reads");
        env.first_home = Some("inside".to_string());
        let mut trunks = FurtherHome::new("trunks", self.tls, self.trunks);
        let mut connections = Connections::default();
        if self.trunks == Transport::Tls {
            trunks.contact_host = Some(NAME.to_string());
            connections = connections.secured("trunks", self.securing(connects_to_bob));
        }
        let peers = self.peers.map(|at| FurtherHome::new("peers", at, Transport::Tcp));
        env.further_homes = std::iter::once(trunks).chain(peers).collect();
        env.bind_with("mixed-transports", &connections).await.expect("bound")
    }

    fn route(&self, callee: Callee) -> RouteDecision {
        let at = PARTIES.iter().position(|name| *name == callee.party).expect("a party");
        let at = self.parties[at];
        let mut route = route_to(&at.ip().to_string(), at.port());
        route.destination = match callee.over {
            Transport::Tls => {
                route.destination.on_home("trunks").over(callee.over).to_peer(callee.party)
            }
            Transport::Tcp => {
                let home = if self.peers.is_some() { "peers" } else { "trunks" };
                route.destination.on_home(home).over(callee.over)
            }
            _ => route.destination.on_home("inside"),
        };
        route
    }

    fn engine(&self, sends: Sends) -> ScriptedDecisionEngine {
        let (from_udp, from_tls) = (self.route(sends.from_udp), self.route(sends.from_tls));
        let of_trunks = format!("SIP/2.0/{} ", self.trunks.in_via());
        ScriptedDecisionEngine::builder()
            .fallback(move |call| {
                let is_of_trunks = |via: &String| via.starts_with(&of_trunks);
                let from_trunks = call.via.first().is_some_and(is_of_trunks);
                let route = if from_trunks { &from_tls } else { &from_udp };
                NewCallResponse::Route(route.clone())
            })
            .build()
    }
}

impl Drop for Places {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
