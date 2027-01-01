//! A call the system saw, met by an outage after it began: judged as if there had been none,
//! the outage told beside the verdict.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

/// Carries a connection to `listener` on to `node` until the 200 to an INVITE crosses to the
/// party: both end there, and nobody takes another.
async fn until_the_200(listener: TcpListener, node: SocketAddr) {
    let (mut party, _) = listener.accept().await.expect("the party connects");
    let mut node = TcpStream::connect(node).await.expect("the node listens");
    let (mut of_party, mut of_node) = (vec![0; 65_536], vec![0; 65_536]);
    loop {
        tokio::select! {
            read = party.read(&mut of_party) => {
                let bytes = &of_party[..read.expect("the party is there")];
                node.write_all(bytes).await.expect("the node takes it");
            }
            read = node.read(&mut of_node) => {
                let bytes = &of_node[..read.expect("the node is there")];
                party.write_all(bytes).await.expect("the party takes it");
                let text = String::from_utf8_lossy(bytes);
                if text.contains("SIP/2.0 200 ") && text.contains(" INVITE\r\n") {
                    return;
                }
            }
        }
    }
}

/// The case of `lane`'s calls, its caller's ACK 100 ms after the 200.
fn acknowledged_late(lane: &Lane) -> PathBuf {
    let (source, case) = (fixture("alice-dials-a-number"), lane.dir.join("case"));
    std::fs::create_dir_all(case.join("resources")).expect("a directory");
    for file in std::fs::read_dir(source.join("resources")).expect("its resources") {
        let file = file.expect("one");
        std::fs::copy(file.path(), case.join("resources").join(file.file_name())).expect("copied");
    }
    let text = std::fs::read_to_string(source.join("scenario.json")).expect("the scenario");
    let mut document: Value = serde_json::from_str(&text).expect("JSON");
    let ack = document["flow"].as_array_mut().expect("a flow").iter_mut();
    let ack = ack.filter(|step| step["msg"]["method"] == "ACK" && step["op"] == "send");
    ack.for_each(|step| step["delay"]["ms"] = json!(100));
    std::fs::write(case.join("scenario.json"), document.to_string()).expect("written");
    case
}

/// The ACK of a caller over TCP has no connection to go on, its INVITE had one.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_call_the_system_saw_is_judged_as_if_there_had_been_no_outage_and_says_there_was() {
    let mut lane = Lane::from_tls("over-met-by-an-outage", 120, false);
    lane.places.trunks = Transport::Tcp;
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));
    let way = connections_lab::node::free(&lane.places.tls.ip().to_string());
    let listener = rt.block_on(TcpListener::bind(way)).expect("bound");
    rt.spawn(until_the_200(listener, lane.places.tls));
    (lane.ingress, lane.called_side) = (way, None);
    let alice = lane.at(ALICE);
    lane.parties = vec![json!({
        "address": alice, "transport": "tcp", "listens": false, "outsides": [way]
    })];
    let (out, mut spec) = lane.cell(0, &acknowledged_late(&lane));
    spec["run"]["endpoint_addresses"]["caller"] = json!(alice.to_string());

    let (batch, _) = lane.ran(&[(out, spec)], Pace::AllAtOnce, &mut |_| {});

    assert_eq!(batch.ran.exits(), [1], "{:#?}\n{}", batch.ran.lines, batch.ran.stderr);
    let cell = batch.ran.lines.iter().find_map(|line| line.get("cell")).expect("a line");
    let said = cell["summary"].as_str().expect("its summary");
    let who = format!("{alice} had no connection to {way}");
    for told in [&who, "closed by the other end", "a failure may come from it"] {
        assert!(said.contains(told), "{told:?} is not in {said}");
    }
    let bundled = std::fs::read_to_string(batch.ran.bundles[0].join("connections.jsonl"));
    let bundled = bundled.expect("its connections");
    let outage: Vec<Value> = bundled
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON"))
        .filter(|line| line.get("outage").is_some())
        .collect();
    assert_eq!(outage.len(), 1, "{bundled}");
    assert_eq!(outage[0]["party"], alice.to_string());
    assert_eq!((&outage[0]["ended"], &outage[0]["toMs"]), (&json!("closed"), &Value::Null));
    assert!(outage[0]["fromMs"].is_i64(), "{bundled}");
}
