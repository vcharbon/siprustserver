//! `pivot-replay batch` on a lane one end of which is on SIP over TLS, the other on UDP: a
//! node of two homes the test stands on loopback, a party that proves a name of its own and
//! keeps one connection to the node for every cell, and either is never connected to or
//! listens too.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use connections_lab::certificates;
use connections_lab::node::{clock, Callee, Places, Sends, NAME};
use serde_json::{json, Value};
use sip_message::Transport;

use crate::fed_batch::{fed, is_line_of, Pace, Ran};
use crate::plain_batch::{each_calls_the_other, fixture, scratch};
use cut::{Ack, Cut};

mod answered_wrong;
mod cut;
mod disconnected;
mod lost_ack;
mod met_by_an_outage;
mod mixed;
mod pinned;
mod secured;
mod stray;

const CELLS: usize = 3;

/// The parties as the certificates of [`Places`] name them.
const ALICE: usize = 0;
const BOB: usize = 1;

fn name_of(party: usize) -> &'static str {
    ["alice", "bob"][party]
}

/// A lane, and the node it runs against.
struct Lane {
    dir: PathBuf,
    places: Places,
    /// Where the node takes SIP of each end's parties.
    ingress: SocketAddr,
    called_side: Option<SocketAddr>,
    /// The parties on TLS, as the batch-spec states them.
    parties: Vec<Value>,
}

impl Lane {
    /// Alice on TLS, bob on UDP.
    fn from_tls(name: &str, net: u8, listens: bool) -> Self {
        let places = Places::on(net);
        let parties = vec![over_tls(&places, ALICE, listens)];
        let (ingress, called_side) = (places.tls, Some(places.udp));
        Self { dir: scratch(name), places, ingress, called_side, parties }
    }

    /// Alice on UDP, bob on TLS.
    fn to_tls(name: &str, net: u8, listens: bool) -> Self {
        let places = Places::on(net);
        let parties = vec![over_tls(&places, BOB, listens)];
        let (ingress, called_side) = (places.udp, Some(places.tls));
        Self { dir: scratch(name), places, ingress, called_side, parties }
    }

    /// Alice reads her certificate and her authority's as before, but for `files`, read as
    /// they are in `elsewhere`.
    fn alice_is_given(&mut self, elsewhere: &Path, files: &[&str]) {
        let given = self.dir.join("given");
        std::fs::create_dir_all(&given).expect("a directory");
        for file in ["ca.pem", "alice.pem", "alice.key"] {
            let from = if files.contains(&file) { elsewhere } else { &self.places.dir };
            std::fs::copy(from.join(file), given.join(file)).expect("copied");
        }
        self.parties[0]["certificates"] = json!(given);
    }

    fn at(&self, party: usize) -> SocketAddr {
        self.places.parties[party]
    }

    /// The run-spec of cell `n`, `case` between alice at `caller` and bob.
    fn cell(&self, n: usize, case: &Path) -> (PathBuf, Value) {
        let out = self.dir.join(format!("cell{n}"));
        let is_on_tls = |party: usize| self.parties.iter().any(|one| one["name"] == name_of(party));
        let alice = match is_on_tls(ALICE) {
            true => self.at(ALICE).to_string(),
            false => format!("{}:0", self.at(ALICE).ip()),
        };
        let number = |call: usize| json!({ "e164": format!("555{call}2{n:02}") });
        let run_spec = json!({
            "case": case,
            "out_dir": out,
            "lane": {
                "kind": "hosted", "name": "over-connections",
                "ingress": self.ingress, "called_side": self.called_side,
                "egress_endpoint": "callee"
            },
            "run": {
                "timing_tolerance_ms": 200,
                "endpoint_addresses": { "caller": alice, "callee": self.at(BOB).to_string() },
                "identities": {
                    "callee": number(0), "c1-called-0-0": number(1), "c2-called-0-0": number(2)
                }
            }
        });
        (out, run_spec)
    }

    /// [`CELLS`] cells of a call from alice to a number of their own.
    fn calls(&self) -> Vec<(PathBuf, Value)> {
        let case = fixture("alice-dials-a-number");
        (0..CELLS).map(|n| self.cell(n, &case)).collect()
    }

    /// The batch of `cells` on the lane, `on_line` told each of its lines.
    fn ran(
        &self,
        cells: &[(PathBuf, Value)],
        pace: Pace,
        on_line: &mut dyn FnMut(&Value),
    ) -> (Batch, Option<i32>) {
        let spec = json!({
            "lane": "over-connections",
            "work_dir": self.dir,
            "parties": self.parties,
            "correlation": {
                "strategy": "to-user", "window_ms": 300, "addresses": [self.at(BOB)]
            }
        });
        let (ran, exit) = fed(&self.dir, &spec, cells, pace, on_line);
        let log = std::fs::read_to_string(self.dir.join("connections.jsonl")).unwrap_or_default();
        let connections =
            log.lines().map(|line| serde_json::from_str(line).expect("an event")).collect();
        (Batch { ran, connections }, exit)
    }

    /// Its [`calls`](Self::calls) at once, each passed and all up at one instant.
    fn passes_at_once(&self) -> Batch {
        let (batch, exit) = self.ran(&self.calls(), Pace::AllAtOnce, &mut |_| {});
        assert_eq!(exit, Some(0), "{}", batch.ran.stderr);
        batch.assert_passed();
        assert!(batch.ran.all_up_at_once(), "{:?}", batch.ran.calls());
        batch
    }
}

/// `party` on TLS, one connection kept to the node.
fn over_tls(places: &Places, party: usize, listens: bool) -> Value {
    json!({
        "address": places.parties[party],
        "transport": "tls",
        "listens": listens,
        "outsides": [format!("{NAME}@{}", places.tls)],
        "certificates": places.dir,
        "name": name_of(party)
    })
}

/// A batch that ended, and what became of its parties' connections.
struct Batch {
    ran: Ran,
    connections: Vec<Value>,
}

impl Batch {
    fn assert_passed(&self) {
        let Self { ran, .. } = self;
        assert!(ran.exits().iter().all(|exit| *exit == 0), "{:#?}\n{}", ran.lines, ran.stderr);
        assert_eq!(ran.exits().len(), ran.bundles.len());
        assert!(ran.every_call_passed(), "{}", ran.stderr);
        assert!(!ran.stderr.contains("correlated to no cell"), "{}", ran.stderr);
        for entry in ran.bundles.iter().flat_map(|bundle| recorded(bundle)) {
            let note = entry["note"].as_str().unwrap_or_default();
            assert!(!note.contains("no reachable Via"), "answered elsewhere: {entry}");
        }
    }

    /// What the `end` line tells of the connections.
    fn told(&self) -> &Value {
        let end = self.ran.lines.iter().find_map(|line| line.get("end")).expect("an end line");
        &end["connections"]
    }

    /// Whether each connection that `happened` was its party's own.
    fn owners(&self, happened: &str) -> Vec<bool> {
        let events = self.connections.iter().filter(|event| event["happened"] == happened);
        events.map(|event| event["isOwn"].as_bool().expect("an owner")).collect()
    }

    /// One connection carried it all: its party's own, never lost, none asked by the node.
    fn assert_on_one_connection(&self) {
        assert_eq!(self.connections.len(), 1, "{:?}", self.connections);
        assert_eq!(self.owners("opened"), [true]);
        assert_eq!(*self.told(), json!({ "opened": 1, "lost": [], "refused": 0 }));
    }
}

/// Every message the bundle at `out` recorded, on any leg.
fn recorded(out: &Path) -> Vec<Value> {
    let legs = std::fs::read_dir(out.join("recording")).expect("a recording");
    legs.flat_map(|leg| {
        let text = std::fs::read_to_string(leg.expect("a leg").path()).expect("its messages");
        text.lines().map(|line| serde_json::from_str(line).expect("JSON")).collect::<Vec<Value>>()
    })
    .collect()
}

fn failures(out: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(out.join("verdict.json")).expect("a verdict");
    let verdict: Value = serde_json::from_str(&text).expect("JSON");
    verdict["failures"].as_array().cloned().unwrap_or_default()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime")
}

#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn cells_of_a_caller_on_tls_and_a_called_party_on_udp_pass_at_once_on_one_connection() {
    let lane = Lane::from_tls("over-from-tls", 90, false);
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));

    lane.passes_at_once().assert_on_one_connection();
}

#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn cells_of_a_caller_on_udp_and_a_party_dialled_by_its_name_pass_at_once_on_its_connection() {
    let lane = Lane::to_tls("over-to-tls", 91, false);
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Tls), false));

    lane.passes_at_once().assert_on_one_connection();
}

#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn the_nodes_attempts_to_connect_to_a_party_that_does_not_listen_are_in_the_result() {
    let lane = Lane::to_tls("over-refused", 92, false);
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Tls), true));

    let batch = lane.passes_at_once();
    assert_eq!(batch.owners("opened"), [true]);
    let refused = batch.owners("refused");
    assert!(!refused.is_empty() && refused.iter().all(|is_own| !is_own), "{refused:?}");
    assert_eq!(batch.told()["refused"], refused.len());
}

#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn cells_of_a_caller_on_tls_that_listens_pass_at_once() {
    let lane = Lane::from_tls("over-from-listening", 93, true);
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));

    lane.passes_at_once().assert_on_one_connection();
}

/// Resolves once `at` takes connections, or a while after.
async fn listening(at: SocketAddr) {
    let taken = async {
        while tokio::net::TcpStream::connect(at).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), taken).await;
}

/// The node starts once bob listens, so that it has a connection to him before the first
/// cell. `called_side` is the address the lane says it dials bob from.
fn to_a_party_the_node_connects_to(name: &str, net: u8, called_side: &str) -> (Lane, Batch, i32) {
    let mut lane = Lane::to_tls(name, net, true);
    if !called_side.is_empty() {
        lane.called_side = Some(called_side.parse().expect("an address"));
    }
    let rt = runtime();
    let (batch, exit) = std::thread::scope(|scope| {
        let node = scope.spawn(|| {
            rt.block_on(async {
                listening(lane.at(BOB)).await;
                lane.places.node(Sends::to_bob(Transport::Tls), true).await
            })
        });
        let ran = lane.ran(&lane.calls(), Pace::AllAtOnce, &mut |_| {});
        drop(node.join().expect("the node"));
        ran
    });
    (lane, batch, exit.expect("an exit code"))
}

#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn cells_to_a_party_the_node_connects_to_pass_the_source_check_at_once() {
    let (_, batch, exit) = to_a_party_the_node_connects_to("over-to-listening", 94, "");

    assert_eq!(exit, 0, "{}", batch.ran.stderr);
    batch.assert_passed();
    let mut opened = batch.owners("opened");
    opened.sort();
    assert_eq!(opened, [false, true], "bob's own, and the node's");
}

/// The node dials bob on the connection it opened, from its own address, which is not the
/// one the lane states.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_request_on_a_connection_from_another_address_than_its_sides_fails_the_cell() {
    let elsewhere = "127.0.95.99:5061";
    let (lane, batch, _) = to_a_party_the_node_connects_to("over-other-side", 95, elsewhere);

    assert_eq!(batch.ran.exits(), [1; CELLS], "{}", batch.ran.stderr);
    for bundle in &batch.ran.bundles {
        let failures = failures(bundle);
        assert_eq!(failures.len(), 1, "{failures:#?}");
        assert_eq!(failures[0]["site"], "per-side source");
        assert_eq!(failures[0]["expected"], elsewhere);
        let observed = failures[0]["observed"].as_str().expect("the requests");
        let invite = observed.split("; ").next().expect("one");
        let from = invite.strip_prefix("INVITE to callee from ").expect("the INVITE first");
        let from: SocketAddr = from.parse().expect("an address");
        assert_eq!(from.ip(), lane.places.tls.ip());
        assert_ne!(from.port(), lane.places.tls.port(), "on the connection the node opened");
    }
}

#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_party_on_tls_places_a_call_then_is_dialled_on_the_connection_it_placed_it_on() {
    let lane = Lane::from_tls("over-both-ways", 96, false);
    let rt = runtime();
    let sends = Sends {
        from_tls: Callee { party: "bob", over: Transport::Udp },
        from_udp: Callee { party: "alice", over: Transport::Tls },
    };
    let _node = rt.block_on(lane.places.node(sends, false));
    let case = each_calls_the_other(&lane.dir);
    let cells: Vec<_> = (0..CELLS).map(|n| lane.cell(n, &case)).collect();

    let (batch, exit) = lane.ran(&cells, Pace::AllAtOnce, &mut |_| {});
    assert_eq!(exit, Some(0), "{}", batch.ran.stderr);
    batch.assert_passed();
    for n in 0..CELLS {
        assert_eq!(batch.ran.recorded(n, "A", "out", "INVITE ", "INVITE"), 1);
        assert_eq!(batch.ran.recorded(n, "D", "in", "INVITE ", "INVITE"), 1);
    }
    batch.assert_on_one_connection();
}

/// The batch does not start, and says whose connection did not open, to where and why.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_batch_whose_party_or_system_proves_nothing_does_not_start_and_says_why() {
    let strangers = scratch("over-strangers");
    certificates::write(&strangers, &["alice".to_string()], &clock()).expect("certificates");
    let mut foreign_party = Lane::from_tls("over-foreign-party", 97, false);
    foreign_party.alice_is_given(&strangers, &["alice.pem", "alice.key"]);
    let mut foreign_system = Lane::from_tls("over-foreign-system", 98, false);
    foreign_system.alice_is_given(&strangers, &["ca.pem"]);

    let rt = runtime();
    std::thread::scope(|scope| {
        for (lane, why) in [(&foreign_party, "refused_by_peer"), (&foreign_system, "untrusted")] {
            let rt = &rt;
            scope.spawn(move || {
                let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));
                let (batch, exit) = lane.ran(&lane.calls(), Pace::AllAtOnce, &mut |_| {});
                let stderr = &batch.ran.stderr;
                assert_eq!(exit, Some(3), "{stderr}");
                assert!(batch.ran.exits().is_empty(), "no cell runs: {:?}", batch.ran.lines);
                let who = format!("{} to {}", lane.at(ALICE), lane.places.tls);
                assert!(stderr.contains(&who) && stderr.contains(why), "{stderr}");
            });
        }
    });
}

/// The batch of the lane's cells one after another, alice's connection cut as she sends the
/// ACK of the second cell's call.
fn cut_at_the_second_ack(lane: &mut Lane, ack: Ack) -> (Batch, Option<i32>, SocketAddr) {
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));
    let cut = rt.block_on(Cut::before(lane.places.tls, ack));
    (lane.ingress, lane.called_side) = (cut.at, None);
    lane.parties[0]["outsides"] = json!([format!("{NAME}@{}", cut.at)]);

    let (batch, exit) = lane.ran(&lane.calls(), Pace::OneSettledAtATime, &mut |line| {
        if is_line_of(line, "settled", 0) {
            cut.at_the_ack_of_the_next_call();
        }
    });
    (batch, exit, cut.at)
}

/// The second cell's call is up as its caller's connection is cut: the caller opens
/// another, its BYE goes on it, and the loss is told at the end and by the cell it met, in its
/// bundle and its line. The third cell began after it.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_connection_lost_in_mid_batch_is_opened_again_and_the_loss_is_in_the_result() {
    let mut lane = Lane::from_tls("over-lost", 99, false);
    let (batch, exit, cut_at) = cut_at_the_second_ack(&mut lane, Ack::Delivered);

    assert_eq!(exit, Some(0), "{}", batch.ran.stderr);
    batch.assert_passed();
    let told = batch.told();
    assert_eq!((&told["opened"], &told["refused"]), (&json!(2), &json!(0)), "{told}");
    let lost = told["lost"].as_array().expect("the losses");
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert_eq!(lost[0]["party"], lane.at(ALICE).to_string());
    assert_eq!(lost[0]["to"], cut_at.to_string());
    assert!(lost[0]["againAfterMs"].as_i64().is_some_and(|ms| ms < 1_000), "{lost:?}");
    let cells = batch.ran.lines.iter().filter_map(|line| line.get("cell"));
    for (n, cell) in cells.enumerate().skip(1) {
        let bundled = std::fs::read_to_string(batch.ran.bundles[n].join("connections.jsonl"));
        let bundled = bundled.expect("how its party stood");
        let (is_met, summary) = (n == 1, cell["summary"].as_str().expect("its summary"));
        assert_eq!(summary.contains("had no connection to"), is_met, "{n}: {summary}");
        for event in ["closed", "opened"] {
            let event = format!("\"happened\":\"{event}\"");
            assert_eq!(bundled.contains(&event), is_met, "{n}: {bundled}");
        }
    }
}
