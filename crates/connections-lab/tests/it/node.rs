//! A node of two homes on loopback, UDP and TLS: the system between parties of two
//! transports.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::B2buaCore;
use b2bua_runner_kit::{ConfigCheck, Connections, FurtherHome, RunnerBase, RunnerEnv};
use connections_lab::certificates;
use sip_message::Transport;
use sip_net::stream::PeerName;
use sip_tls::{Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};

use crate::lab::{clock, free};

/// The name the node's certificate is for.
pub const NAME: &str = "node.example";

/// More than a runtime can be busy: the generator's own work runs on the node's.
const NEVER_OVERLOADED: f64 = 1.1;

const PARTIES: [&str; 3] = ["alice", "bob", "charlie"];

/// Where the node and the parties are, on addresses of `127.0.<net>.0/24` alone.
pub struct Places {
    pub dir: PathBuf,
    /// The node's home over UDP and its home over TLS.
    pub udp: SocketAddr,
    pub tls: SocketAddr,
    pub parties: [SocketAddr; 3],
    pub probes: [SocketAddr; 2],
}

impl Places {
    pub fn on(net: u8) -> Self {
        let at = |host: u8| free(&format!("127.0.{net}.{host}"));
        let dir = std::env::temp_dir().join(format!("node-{net}-{}", std::process::id()));
        let names: Vec<String> =
            PARTIES.iter().chain([&NAME]).map(|name| name.to_string()).collect();
        certificates::write(&dir, &names, &clock()).expect("certificates");
        let [alice, bob, charlie] = [at(21), at(22), at(23)];
        let (parties, probes) = ([alice, bob, charlie], [at(3), at(4)]);
        Self { dir, udp: at(1), tls: at(2), parties, probes }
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

    /// The node, serving, bob on `callee`.
    pub async fn node(
        &self,
        callee: Transport,
        connects_to_bob: bool,
    ) -> (RunnerBase, Arc<B2buaCore>) {
        let stated = |variable: &str| match variable {
            "B2BUA_LISTEN" | "B2BUA_ADVERTISE" => Some(self.udp.to_string()),
            "B2BUA_METRICS" => Some(self.probes[0].to_string()),
            "B2BUA_MODE" => Some("standalone".to_string()),
            "B2BUA_OVERLOAD_PANIC_ELU_THRESHOLD" => Some(NEVER_OVERLOADED.to_string()),
            _ => None,
        };
        let mut env = RunnerEnv::from_lookup(stated).expect("the environment reads");
        env.first_home = Some("inside".to_string());
        let mut trunks = FurtherHome::new("trunks", self.tls, Transport::Tls);
        trunks.contact_host = Some(NAME.to_string());
        env.further_homes = vec![trunks];
        let connections = Connections::default().secured("trunks", self.securing(connects_to_bob));
        let base = env.bind_with("mixed-transports", &connections).await.expect("bound");
        let deps = base.deps(Arc::new(to_bob(self.parties[1], callee)), None).await;
        let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
        (base, core)
    }
}

impl Drop for Places {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Every call goes to bob, at `bob`, over `callee`.
fn to_bob(bob: SocketAddr, callee: Transport) -> ScriptedDecisionEngine {
    let mut route = route_to(&bob.ip().to_string(), bob.port());
    route.destination = match callee {
        Transport::Tls => route.destination.on_home("trunks").over(callee).to_peer(PARTIES[1]),
        _ => route.destination.on_home("inside"),
    };
    ScriptedDecisionEngine::builder()
        .fallback(move |_| NewCallResponse::Route(route.clone()))
        .build()
}
