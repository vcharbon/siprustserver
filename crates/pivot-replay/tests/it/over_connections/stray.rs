//! A request outside any dialog the system sends a caller on a connection.

use std::io::Write;

use super::*;

/// It reaches no cell: the batch states it, and the calls in hand go on.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_request_outside_any_dialog_sent_a_connected_caller_is_stated() {
    let mut lane = Lane::from_tls("over-stray", 103, false);
    let peers = connections_lab::node::free(&lane.places.tls.ip().to_string());
    let alice = lane.at(ALICE);
    lane.places.peers = Some(peers);
    lane.ingress = peers;
    let cells = lane.calls();
    lane.parties = vec![json!({
        "address": alice, "transport": "tcp", "listens": true, "outsides": [peers]
    })];
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Udp), false));

    let mut opened = Vec::new();
    let (batch, exit) = lane.ran(&cells, Pace::AllAtOnce, &mut |line| {
        if is_line_of(line, "settled", 0) && opened.is_empty() {
            let mut connection = std::net::TcpStream::connect(alice).expect("alice listens");
            let options = format!(
                "OPTIONS sip:{alice} SIP/2.0\r\nVia: SIP/2.0/TCP {peers};branch=z9hG4bK-stray\r\n\
                 Max-Forwards: 70\r\nFrom: <sip:prober@{peers}>;tag=stray\r\nTo: <sip:{alice}>\r\n\
                 Call-ID: stray@{peers}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
            );
            connection.write_all(options.as_bytes()).expect("sent");
            opened.push(connection);
        }
    });

    assert_eq!(opened.len(), 1, "{}", batch.ran.stderr);
    assert_eq!((batch.ran.exits(), exit), (vec![0; CELLS], Some(0)), "{}", batch.ran.stderr);
    let stated = batch.ran.stderr.lines().find(|line| line.contains("correlated to no cell"));
    assert!(stated.is_some_and(|line| line.contains("OPTIONS sip:")), "{}", batch.ran.stderr);
}
