//! A bind at port 0 on real loopback UDP: the harness hands back, and records
//! the lane under, the port the OS gave, so a scene on a real network takes a
//! port no other process can take between its pick and its bind.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use layer_harness::{NetworkTag, RecordedScenario, TransportKind};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_message::generators::{generate_response, GenerateResponseOpts, OutOfDialogMethod};
use sip_message::{CustomParser, SipMessage, SipParser};
use sip_net::{RealSignalingNetwork, SignalingNetwork};

/// The names and network of the lane recorded at `addr`.
fn lane_at(scenario: &RecordedScenario, addr: SocketAddr) -> (Vec<String>, NetworkTag) {
    let lane = scenario.lanes.iter().find(|l| l.addr == addr);
    let lane = lane.unwrap_or_else(|| panic!("a lane at {addr}: {:?}", scenario.lanes));
    (lane.names.clone(), lane.network)
}

/// Alice sends an OPTIONS for bob through a SUT bound at port 0, which answers
/// 480 to its source; a fixture peer and a media bind sit bound at port 0
/// too. Each address
/// handed back is the OS's port, each lane is recorded there under its own
/// name, and the OPTIONS is on the trace to the SUT.
#[tokio::test]
async fn a_sut_bound_at_port_zero_is_recorded_at_the_port_the_os_gave() {
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        "sut-bound-at-port-zero",
        net,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let alice = h.agent("alice", "127.0.0.1:0").await;
    let bob = h.agent("bob", "127.0.0.1:0").await;
    let (peer, peer_addr) = h.bind_peer("carol", "127.0.0.1:0").await;
    let (media, media_addr) = h.bind_media_peer("carol-media", "127.0.0.1:0").await;
    let (sut, sut_addr) = h.bind_sut("sut", "127.0.0.1:0").await;
    assert_ne!(sut_addr.port(), 0, "the SUT's address is the port the OS gave");
    assert_eq!(sut_addr, sut.local_addr());
    assert_eq!(peer_addr, peer.local_addr(), "the peer's address is the port the OS gave");
    assert_ne!(media_addr.port(), 0, "the media bind's address is the port the OS gave");
    assert_eq!(media_addr, media.local_addr());

    let mut options =
        alice.request(OutOfDialogMethod::Options, &bob).through(sut_addr).send().await;
    let packet = sut.recv().await.expect("the OPTIONS reaches the SUT");
    let Ok(SipMessage::Request(req)) = CustomParser::new().parse(&packet.raw) else {
        panic!("a request");
    };
    let opts = GenerateResponseOpts { to_tag: Some("sut-tag".into()), ..Default::default() };
    let answer =
        generate_response(&req, 480, "Temporarily Unavailable", &opts).expect("the SUT's answer");
    sut.send_to(answer.image(), packet.src).await.expect("the answer leaves");
    options.expect(480).await;

    let to_sut: Vec<_> = h.wire_entries().into_iter().filter(|e| e.to == sut_addr).collect();
    assert_eq!(to_sut.len(), 1, "the OPTIONS is on the trace to the SUT's port");
    let alice_addr = alice.addr();
    let run = h.finish().await;
    let scenario = run.scenario();
    assert_eq!(lane_at(&scenario, sut_addr), (vec!["sut".to_string()], NetworkTag::Core));
    assert_eq!(lane_at(&scenario, alice_addr), (vec!["alice".to_string()], NetworkTag::Ext));
    assert_eq!(lane_at(&scenario, peer_addr), (vec!["carol".to_string()], NetworkTag::Ext));
    let media_lane = (vec!["carol-media".to_string()], NetworkTag::Ext);
    assert_eq!(lane_at(&scenario, media_addr), media_lane);
    let conflicts: Vec<_> =
        scenario.anomalies.iter().filter(|a| a.kind == "nameConflict").collect();
    assert!(conflicts.is_empty(), "no two binds share a lane: {conflicts:?}");
}
