//! Drawn calls between parties of two transports, each ending as the same call does
//! between two parties on UDP, and a party the system never connects to.

use std::collections::BTreeMap;

use callfuzz::stamp::STAMP_PREFIX;
use callfuzz_load::product::Fuzzed;
use connections_lab::node::{Places, Sends, NAME};
use serde_json::Value;
use sip_message::Transport;

use crate::lab::json_lines;

/// The cells whose outcome no race decides, and that wait for no timeout.
const CELLS: &str = "end=caller-bye|callee-bye|cancel-after-1xx|bye-before-ack,talk=short";

pub(crate) struct Ran {
    calls: Vec<Value>,
    connections: Vec<Value>,
    index: Value,
}

/// `callfuzz-loadgen`, its calls placed at `target`, with `flags`.
async fn drawn(places: &Places, target: std::net::SocketAddr, flags: &str) -> Ran {
    drawn_by("transparent", places, target, flags).await
}

/// [`drawn`], each call reaching its callee by the policy `egress`.
async fn drawn_by(egress: &str, places: &Places, target: std::net::SocketAddr, flags: &str) -> Ran {
    drawn_among(CELLS, egress, places, target, flags).await
}

/// [`drawn_by`], among the cells `cells` keeps.
pub(crate) async fn drawn_among(
    cells: &str,
    egress: &str,
    places: &Places,
    target: std::net::SocketAddr,
    flags: &str,
) -> Ran {
    let [alice, bob, charlie] = places.parties;
    let endpoints = serde_json::json!({
        "infraShape": "mixed-transports",
        "recvTimeoutMs": 12_000,
        "egress": egress,
        "roles": {"alice": alice, "bob": bob, "charlie": charlie, "lb": target},
    });
    let (file, out) = (places.dir.join("endpoints.json"), places.dir.join("report"));
    std::fs::write(&file, endpoints.to_string()).expect("written");
    let line = format!(
        "callfuzz-loadgen --endpoint-config {} --out-dir {} --metrics-addr {} \
         --tls-dir {} --outside {NAME}@{} --correlate to-user --scenario fz_cell=1 \
         --fuzz-black-box --fuzz-rate nat=0 --fuzz-rate origin-break=0 --fuzz-cells {cells} --cps 20 --duration 5 \
         {flags}",
        file.display(),
        out.display(),
        places.probes[1],
        places.dir.display(),
        places.tls,
    );
    let product = Fuzzed::default();
    let (own, args) =
        loadgen::app::parse_from(&product, line.split_whitespace()).expect("the flags read");
    loadgen::app::run(&product, &own, args).await.expect("runs");
    let connections = std::fs::read_to_string(out.join(loadgen::app::CONNECTIONS_FILE));
    let connections = connections.unwrap_or_default();
    let read = |name: &str| std::fs::read_to_string(out.join(name)).expect("a report");
    Ran {
        calls: json_lines(&read("call-outcomes.jsonl")),
        connections: json_lines(&connections),
        index: serde_json::from_str(&read("load-result.json")).expect("JSON"),
    }
}

impl Ran {
    /// The verdict of each call by the seed it was drawn from, which its Call-ID states.
    pub(crate) fn verdicts(&self) -> BTreeMap<&str, &str> {
        fn verdict(call: &Value) -> Option<(&str, &str)> {
            let stamped = call["call_id"].as_str()?.strip_prefix(STAMP_PREFIX)?;
            Some((stamped.split('-').next()?, call["producer_verdict"].as_str()?))
        }
        self.calls.iter().map(|call| verdict(call).expect("a drawn call")).collect()
    }

    /// The addresses of the parties of the connections that `happened`.
    pub(crate) fn parties(&self, happened: &str) -> Vec<&str> {
        let events = self.connections.iter().filter(|event| event["happened"] == happened);
        events.filter_map(|event| event["party"].as_str()).collect()
    }

    pub(crate) fn refused(&self) -> u64 {
        self.index["canaries"]["connectionsRefused"].as_u64().expect("a count")
    }
}

/// The same draw with both parties on UDP, on a node of its own at `net`.
async fn drawn_over_udp(net: u8) -> Ran {
    let places = Places::on(net);
    let _node = places.node(Sends::to_bob(Transport::Udp), false).await;
    drawn(&places, places.udp, "").await
}

/// `ran`'s calls end one by one as those of `plain`, the same draw over UDP: each on an
/// ending its cell accepts.
fn assert_as_over_udp(ran: &Ran, plain: &Ran) {
    assert!(plain.connections.is_empty());
    let (over_udp, across) = (plain.verdicts(), ran.verdicts());
    assert!(over_udp.len() >= 60, "{} calls placed", over_udp.len());
    assert_eq!(across.len(), ran.calls.len(), "each call has a seed of its own");
    let is_accepted = |one: &str| one.starts_with("ok:") || one.starts_with("degraded:");
    assert!(over_udp.values().all(|one| is_accepted(one)), "{over_udp:?}");
    assert_eq!(across, over_udp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn drawn_calls_of_a_caller_on_tls_to_a_callee_on_udp_end_as_over_udp() {
    let places = Places::on(77);
    let _node = places.node(Sends::to_bob(Transport::Udp), false).await;
    let (ran, plain) =
        tokio::join!(drawn(&places, places.tls, "--party-transport alice=tls"), drawn_over_udp(80));
    assert_eq!(ran.parties("opened"), [places.parties[0].to_string()]);
    assert_eq!(ran.refused(), 0);
    assert_as_over_udp(&ran, &plain);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn drawn_calls_of_a_caller_on_udp_to_a_callee_on_tls_end_as_over_udp() {
    let places = Places::on(78);
    let _node = places.node(Sends::to_bob(Transport::Tls), false).await;
    let (ran, plain) =
        tokio::join!(drawn(&places, places.udp, "--party-transport bob=tls"), drawn_over_udp(81));
    assert_eq!(ran.parties("opened"), [places.parties[1].to_string()]);
    assert_eq!(ran.refused(), 0);
    assert_as_over_udp(&ran, &plain);
}

/// The system keeps trying to have a connection of its own to the callee: each is refused,
/// written down and counted, and the calls go on the one the callee opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_callee_never_connected_to_takes_its_calls_and_the_attempts_are_told() {
    let places = Places::on(79);
    let _node = places.node(Sends::to_bob(Transport::Tls), true).await;
    let (ran, plain) = tokio::join!(
        drawn(&places, places.udp, "--party-transport bob=tls --no-listen bob"),
        drawn_over_udp(82)
    );
    let bob = places.parties[1].to_string();
    assert_eq!(ran.parties("opened"), [bob.as_str()], "its own alone");
    let refused = ran.parties("refused");
    assert!(!refused.is_empty() && refused.iter().all(|party| *party == bob), "{refused:?}");
    assert_eq!(ran.refused(), refused.len() as u64);
    assert_as_over_udp(&ran, &plain);
}

/// The system reads where each call goes, and over what, from the call alone: a callee over
/// `over` on a node of its own at `net`, the same draw over UDP at the next.
async fn assert_pinned_as_over_udp(net: u8, trunks: Transport, over: &str) {
    let mut places = Places::on(net);
    places.trunks = trunks;
    places.tls = connections_lab::node::free(&places.udp.ip().to_string());
    let _node = places.node_by_api_call(false).await;
    let flags = format!("--party-transport bob={over}");
    let pinned = drawn_by("api-call-pin", &places, places.udp, &flags);
    let (ran, plain) = tokio::join!(pinned, drawn_over_udp(net + 1));
    let opened = ran.parties("opened");
    let bob = places.parties[1].to_string();
    assert!(!opened.is_empty() && opened.iter().all(|party| *party == bob), "{opened:?}");
    assert_as_over_udp(&ran, &plain);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn drawn_calls_pinned_to_a_callee_on_tcp_end_as_over_udp() {
    assert_pinned_as_over_udp(83, Transport::Tcp, "tcp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn drawn_calls_pinned_to_a_callee_on_tls_end_as_over_udp() {
    assert_pinned_as_over_udp(85, Transport::Tls, "tls").await;
}
