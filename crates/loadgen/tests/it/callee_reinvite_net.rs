//! A callee's client transactions outlive the call that released it: a
//! non-2xx final to its re-INVITE arriving after the callee endpoint dropped is
//! ACKed from the mux, each retransmission of it too (RFC 3261 §17.1.1.3), a
//! repeated final to its INFO is absorbed (§17.1.2.2), and none is an orphan;
//! a final to a request it never sent stays one. A raw peer plays the SUT over
//! the simulated fabric under a paused clock.

use std::sync::Arc;
use std::time::Duration;

use loadgen::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};
use sip_message::sniff::{call_id, cseq_value, via_branch};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::fake_rig::*;

const BOB: u16 = 46511;
const SUT: u16 = 46519;
const CID: &str = "cid-callee-reinvite";
const REINVITE_BRANCH: &str = "z9hG4bK-bob-reinvite";

/// The SUT's initial INVITE to the callee endpoint.
fn sut_invite() -> Vec<u8> {
    format!(
        "INVITE sip:bob@127.0.0.1:{BOB} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{SUT};branch=z9hG4bK-sut-1\r\n\
         Max-Forwards: 70\r\nCall-ID: {CID}\r\nX-Loadgen-Id: tok-{CID}\r\n\
         From: <sip:sut@h>;tag=s1\r\nTo: <sip:bob@h>\r\nCSeq: 1 INVITE\r\n\
         Contact: <sip:sut@127.0.0.1:{SUT}>\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// bob's 200 to it, To tag `b1`.
fn bob_200() -> Vec<u8> {
    format!(
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:{SUT};branch=z9hG4bK-sut-1\r\n\
         Call-ID: {CID}\r\nFrom: <sip:sut@h>;tag=s1\r\nTo: <sip:bob@h>;tag=b1\r\n\
         CSeq: 1 INVITE\r\nContact: <sip:bob@127.0.0.1:{BOB}>\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// bob's re-INVITE on the dialog.
fn bob_reinvite() -> Vec<u8> {
    format!(
        "INVITE sip:sut@127.0.0.1:{SUT} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{BOB};branch={REINVITE_BRANCH}\r\n\
         Max-Forwards: 70\r\nCall-ID: {CID}\r\nFrom: <sip:bob@h>;tag=b1\r\nTo: <sip:sut@h>;tag=s1\r\n\
         CSeq: 2 INVITE\r\nContact: <sip:bob@127.0.0.1:{BOB}>\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The SUT's 500 to bob's re-INVITE.
fn sut_500() -> Vec<u8> {
    format!(
        "SIP/2.0 500 Server Internal Error\r\nVia: SIP/2.0/UDP 127.0.0.1:{BOB};branch={REINVITE_BRANCH}\r\n\
         Call-ID: {CID}\r\nFrom: <sip:bob@h>;tag=b1\r\nTo: <sip:sut@h>;tag=s1\r\n\
         CSeq: 2 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

async fn bind() -> (Arc<SimulatedSignalingNetwork>, Arc<MuxCore>, Box<dyn UdpEndpoint>) {
    let sim = Arc::new(SimulatedSignalingNetwork::new(1));
    let core = MuxCore::bind_on(
        sim.as_ref(),
        vec![EndpointSpec { addr: addr(BOB), role: Role::Callee }],
        Correlation::header("X-Loadgen-Id"),
        64,
        8,
        RECV,
        sip_clock::Clock::test_at(0),
    )
    .await
    .unwrap();
    let sut = sim.bind_udp(BindUdpOpts::new(addr(SUT), 64)).await.unwrap();
    (sim, core, sut)
}

async fn recv(sut: &dyn UdpEndpoint) -> Option<Vec<u8>> {
    let p = tokio::time::timeout(Duration::from_secs(2), sut.recv()).await.ok().flatten();
    p.map(|p| p.raw.to_vec())
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_late_final_to_a_released_callees_reinvite_is_acked_and_never_an_orphan() {
    let (_sim, core, sut) = bind().await;
    {
        let net = core.network(CallRouting::new(format!("tok-{CID}")).leg(addr(BOB), "bob"));
        let bob = net.bind_udp(BindUdpOpts::new(addr(BOB), 16)).await.unwrap();
        sut.send_to(&sut_invite(), addr(BOB)).await.unwrap();
        let got = tokio::time::timeout(RECV, bob.recv()).await.unwrap().unwrap();
        assert!(got.raw.starts_with(b"INVITE "));
        bob.send_to(&bob_200(), addr(SUT)).await.unwrap();
        assert_eq!(recv(sut.as_ref()).await, Some(bob_200()));
        bob.send_to(&bob_reinvite(), addr(SUT)).await.unwrap();
        assert_eq!(recv(sut.as_ref()).await, Some(bob_reinvite()));
    }

    sut.send_to(&sut_500(), addr(BOB)).await.unwrap();
    let ack = recv(sut.as_ref()).await.expect("the late 500 is ACKed");
    let text = String::from_utf8_lossy(&ack).to_string();
    assert!(text.starts_with("ACK "), "{text}");
    assert_eq!(via_branch(&ack).as_deref(), Some(REINVITE_BRANCH), "the re-INVITE's branch");
    assert_eq!(cseq_value(&ack), "CSeq: 2 ACK");
    assert_eq!(call_id(&ack).as_deref(), Some(CID));

    sut.send_to(&sut_500(), addr(BOB)).await.unwrap();
    assert_eq!(recv(sut.as_ref()).await, Some(ack), "a retransmission draws the same ACK");
    assert_eq!(core.stats().orphans_total(), 0, "no orphan: {:?}", core.stats().samples());
}

/// bob's INFO on the dialog.
fn bob_info() -> Vec<u8> {
    format!(
        "INFO sip:sut@127.0.0.1:{SUT} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{BOB};branch=z9hG4bK-bob-info\r\n\
         Max-Forwards: 70\r\nCall-ID: {CID}\r\nFrom: <sip:bob@h>;tag=b1\r\nTo: <sip:sut@h>;tag=s1\r\n\
         CSeq: 3 INFO\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The SUT's 487 to bob's INFO, ended by the call's release.
fn sut_info_487() -> Vec<u8> {
    format!(
        "SIP/2.0 487 Request Terminated\r\nVia: SIP/2.0/UDP 127.0.0.1:{BOB};branch=z9hG4bK-bob-info\r\n\
         Call-ID: {CID}\r\nFrom: <sip:bob@h>;tag=b1\r\nTo: <sip:sut@h>;tag=s1\r\n\
         CSeq: 3 INFO\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// Bob answers the SUT's INVITE and sends an INFO on the dialog, then his
/// endpoint drops: the call has released.
async fn release_bob_after_his_info(core: &Arc<MuxCore>, sut: &dyn UdpEndpoint) {
    let net = core.network(CallRouting::new(format!("tok-{CID}")).leg(addr(BOB), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(addr(BOB), 16)).await.unwrap();
    sut.send_to(&sut_invite(), addr(BOB)).await.unwrap();
    let got = tokio::time::timeout(RECV, bob.recv()).await.unwrap().unwrap();
    assert!(got.raw.starts_with(b"INVITE "));
    bob.send_to(&bob_200(), addr(SUT)).await.unwrap();
    assert_eq!(recv(sut).await, Some(bob_200()));
    bob.send_to(&bob_info(), addr(SUT)).await.unwrap();
    assert_eq!(recv(sut).await, Some(bob_info()));
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_repeated_final_to_a_released_callees_info_is_absorbed_and_never_an_orphan() {
    let (_sim, core, sut) = bind().await;
    release_bob_after_his_info(&core, sut.as_ref()).await;
    for _ in 0..2 {
        sut.send_to(&sut_info_487(), addr(BOB)).await.unwrap();
    }
    assert_eq!(recv(sut.as_ref()).await, None, "a final to an INFO draws nothing");
    assert_eq!(core.stats().orphans_total(), 0, "no orphan: {:?}", core.stats().samples());
}

/// A final to a request the released dialog never sent names no transaction
/// of the call (RFC 3261 §17.1.3): it is a stray, never absorbed.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_final_to_a_bye_the_released_callee_never_sent_stays_a_stray() {
    let (_sim, core, sut) = bind().await;
    release_bob_after_his_info(&core, sut.as_ref()).await;
    let info_487 = String::from_utf8(sut_info_487()).unwrap();
    let bye_200 = info_487.replace("487 Request Terminated", "200 OK").replace("3 INFO", "4 BYE");
    sut.send_to(bye_200.replace("bob-info", "bob-bye").as_bytes(), addr(BOB)).await.unwrap();
    assert_eq!(recv(sut.as_ref()).await, None, "a stray draws nothing");
    assert_eq!(core.stats().orphans_total(), 1, "one orphan: {:?}", core.stats().samples());
}
