//! A UA-to-UA call whose SIP crosses connections, audited as any other.

use scenario_harness::Harness;
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::fluent_dialog::{SDP_ANSWER, SDP_OFFER};

#[tokio::test(start_paused = true)]
async fn a_call_crosses_one_connection_and_no_datagram() {
    let net = SimulatedSignalingNetwork::new(10);
    let h = Harness::over_connections("call-over-connections", net.clone());
    let alice = h.agent("alice", "192.0.2.1:5060").await;
    let bob = h.agent("bob", "192.0.2.2:5060").await;

    let mut call = alice.invite(&bob).with_sdp(SDP_OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(SDP_ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let counters = net.stream_counters();
    let opened: Vec<_> = counters.iter().map(|(at, c)| (*at, c.dialled, c.accepted)).collect();
    assert_eq!(opened, [(alice.addr(), 1, 0), (bob.addr(), 0, 1)]);
    let report = h.finish().await;
    assert_eq!(report.entries().len(), 6);
}
