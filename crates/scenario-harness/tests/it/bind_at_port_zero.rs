//! A bind at port 0 on real loopback UDP: the harness hands back, and records
//! the lane under, the port the OS gave, so a scene on a real network takes a
//! port no other process can take between its pick and its bind.

use std::sync::Arc;
use std::time::Duration;

use layer_harness::{NetworkTag, TransportKind};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_message::generators::{generate_response, GenerateResponseOpts, OutOfDialogMethod};
use sip_message::{CustomParser, SipMessage, SipParser};
use sip_net::{RealSignalingNetwork, SignalingNetwork};

/// Alice sends an OPTIONS for bob through a SUT bound at port 0, which answers
/// 480 to her Via target: the SUT's address is the OS's port, its lane is
/// recorded there under its name, and the OPTIONS is on the trace to it.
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
    let (sut, sut_addr) = h.bind_sut("sut", "127.0.0.1:0").await;
    assert_ne!(sut_addr.port(), 0, "the SUT's address is the port the OS gave");
    assert_eq!(sut_addr, sut.local_addr());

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
    let run = h.finish().await;
    let lane = run.scenario().lanes.into_iter().find(|l| l.addr == sut_addr);
    let lane = lane.expect("a lane at the SUT's port");
    assert_eq!((lane.names, lane.network), (vec!["sut".to_string()], NetworkTag::Core));
}
