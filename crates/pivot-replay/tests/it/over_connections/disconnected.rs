//! A run that starts while a party's connection is down: it waits for it, and the batch says
//! at its gates which connections are not open.

use std::net::SocketAddr;
use std::time::Duration;

use connections_lab::node::free;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::*;

/// How long the system is away between two runs.
const AWAY: Duration = Duration::from_secs(3);

/// The way to the node, which the test takes away and gives back.
struct Way {
    at: SocketAddr,
    is_open: watch::Sender<bool>,
}

impl Way {
    async fn to(node: SocketAddr) -> Self {
        let at = free(&node.ip().to_string());
        let (is_open, opened) = watch::channel(true);
        let listener = TcpListener::bind(at).await.expect("bound");
        tokio::spawn(carried(at, Some(listener), node, opened));
        Self { at, is_open }
    }
}

/// Carries each connection to `at` on to `node` while the way is open; nobody is at `at`
/// while it is not.
async fn carried(
    at: SocketAddr,
    mut listener: Option<TcpListener>,
    node: SocketAddr,
    mut is_open: watch::Receiver<bool>,
) {
    loop {
        let open = match listener.take() {
            Some(bound) => bound,
            None => TcpListener::bind(at).await.expect("bound again"),
        };
        let mut lines = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                taken = open.accept() => {
                    let (mut party, _) = taken.expect("the party connects");
                    lines.spawn(async move {
                        let mut node = TcpStream::connect(node).await.expect("the node listens");
                        let _ = copy_bidirectional(&mut party, &mut node).await;
                    });
                }
                _ = is_open.wait_for(|open| !open) => break,
            }
        }
        drop((open, lines));
        if is_open.wait_for(|open| *open).await.is_err() {
            return;
        }
    }
}

#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_run_waits_for_a_party_disconnected_as_it_starts_and_the_gates_say_it_is() {
    let mut lane = Lane::from_tls("over-disconnected", 101, false);
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));
    let way = rt.block_on(Way::to(lane.places.tls));
    (lane.ingress, lane.called_side) = (way.at, None);
    lane.parties[0]["outsides"] = json!([format!("{NAME}@{}", way.at)]);

    let cells = lane.calls();
    let (batch, exit) = lane.ran(&cells[..2], Pace::ARunEach, &mut |line| {
        if is_line_of(line, "cell", 0) {
            way.is_open.send_replace(false);
            std::thread::sleep(Duration::from_millis(300));
        }
        if line.get("gates").is_some() {
            let is_open = way.is_open.clone();
            std::thread::spawn(move || {
                std::thread::sleep(AWAY);
                is_open.send_replace(true);
            });
        }
    });

    assert_eq!(batch.ran.exits(), [0, 0], "{:#?}\n{}", batch.ran.lines, batch.ran.stderr);
    assert_eq!(exit, Some(0), "{}", batch.ran.stderr);
    let gates = batch.ran.lines.iter().find_map(|line| line.get("gates")).expect("gates");
    let not_open = gates["connections"]["notOpen"].as_array().expect("those not open");
    assert_eq!(not_open.len(), 1, "{gates}");
    assert_eq!(not_open[0]["party"], lane.at(ALICE).to_string());
    assert_eq!(not_open[0]["to"], way.at.to_string());
    assert!(not_open[0]["why"].as_str().is_some_and(|why| !why.is_empty()), "{gates}");
    assert_eq!(batch.told().get("notOpen"), None, "{}", batch.told());
}

/// Three cells of one run, one after another: the way is taken away once the first settled,
/// and given back once the second has its verdict. The second could send nothing: it is the
/// environment's, and says which end closed the connection it had none of.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_cell_whose_party_cannot_send_is_no_failure_of_the_system() {
    let mut lane = Lane::from_tls("over-outage", 104, false);
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));
    let way = rt.block_on(Way::to(lane.places.tls));
    (lane.ingress, lane.called_side) = (way.at, None);
    lane.parties[0]["outsides"] = json!([format!("{NAME}@{}", way.at)]);

    let (batch, _) = lane.ran(&lane.calls(), Pace::OneSettledAtATime, &mut |line| {
        if is_line_of(line, "settled", 0) {
            way.is_open.send_replace(false);
            std::thread::sleep(AWAY);
        }
        if is_line_of(line, "settled", 1) || is_line_of(line, "cell", 1) {
            way.is_open.send_replace(true);
            std::thread::sleep(AWAY);
        }
    });

    assert_eq!(batch.ran.exits(), [0, 3, 0], "{:#?}\n{}", batch.ran.lines, batch.ran.stderr);
    let cell = batch.ran.lines.iter().filter_map(|line| line.get("cell")).nth(1).expect("a line");
    let said = cell["summary"].as_str().expect("its summary");
    let who = format!("{} had no connection to {}", lane.at(ALICE), way.at);
    assert!(said.contains(&who) && said.contains("INVITE"), "{said}");
    assert!(said.contains("closed by the other end"), "{said}");
    assert!(said.contains("a failure may come from it"), "{said}");
    let met = std::fs::read_to_string(batch.ran.bundles[1].join("connections.jsonl"));
    let met = met.expect("its connections");
    assert!(met.contains("\"closed\""));
    let mut lines = met.lines().map(|line| serde_json::from_str::<Value>(line).expect("JSON"));
    let stood = lines.find(|line| line.get("listens").is_some()).expect("how alice stood");
    assert_eq!(stood["party"], lane.at(ALICE).to_string());
    assert_eq!(stood["notConnectedTo"], json!([way.at]), "{met}");
}
