//! A call's dialog judges read the departures its loss-fact store keeps
//! ([`call_binder`]): bob, a callee endpoint of the mux under the
//! retransmission engine, sends an INFO on his early dialog whose first copy
//! the loss model drops, then refuses the call 486; the INFO's re-send leaves
//! behind that final. A raw peer plays a system under test that answers the
//! re-sent INFO 200 on the dialog gone, the non-compliance the dialog judges
//! exist to catch (RFC 3261 §12.1.2, §12.2.2). A paused current-thread
//! runtime, one simulated fabric.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use e2e_model::LegSpec;
use scenario_harness::dialogs::DIALOG_ENDED_ANSWERED;
use sip_clock::Clock;
use sip_message::generators::InDialogMethod;
use sip_message::sniff;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::{call_binder, call_key, call_routing};
use crate::driver::MuxTransport;
use crate::loss_store::LossStore;
use crate::mux::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};
use crate::{DropDir, TargetedDrop};

const RECV: Duration = Duration::from_secs(20);
const BOB: u16 = 47201;
const PEER: u16 = 47209;

fn addr(p: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], p))
}

/// The peer's initial INVITE to bob.
fn invite() -> Vec<u8> {
    b"INVITE sip:bob@127.0.0.1:47201 SIP/2.0\r\n\
      Via: SIP/2.0/UDP 127.0.0.1:47209;branch=z9hG4bK-ahead-inv\r\nMax-Forwards: 70\r\n\
      Call-ID: cid-ahead\r\nX-Loadgen-Id: tok-ahead\r\n\
      From: <sip:peer@127.0.0.1>;tag=p1\r\nTo: <sip:bob@127.0.0.1>\r\nCSeq: 1 INVITE\r\n\
      Contact: <sip:peer@127.0.0.1:47209>\r\nContent-Length: 0\r\n\r\n"
        .to_vec()
}

/// The peer's `status` response to the request `raw`, its dialog headers
/// copied from it.
fn answer(raw: &[u8], status: &str) -> Vec<u8> {
    let copied = ["Via", "From", "To", "Call-ID", "CSeq"]
        .map(|name| format!("{name}: {}\r\n", sniff::header_value(raw, name).unwrap()));
    format!("SIP/2.0 {status}\r\n{}Content-Length: 0\r\n\r\n", copied.concat()).into_bytes()
}

/// The peer's ACK to the non-2xx final `raw` of its INVITE (RFC 3261
/// §17.1.1.3).
fn ack(raw: &[u8]) -> Vec<u8> {
    let to = sniff::header_value(raw, "To").unwrap();
    format!(
        "ACK sip:bob@127.0.0.1:47201 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:47209;branch=z9hG4bK-ahead-inv\r\nMax-Forwards: 70\r\n\
         Call-ID: cid-ahead\r\nFrom: <sip:peer@127.0.0.1>;tag=p1\r\nTo: {to}\r\n\
         CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The next datagram the peer takes, by its first line.
async fn take(peer: &dyn UdpEndpoint, first_line: &str) -> Vec<u8> {
    loop {
        let got = tokio::time::timeout(RECV, peer.recv()).await.unwrap().unwrap();
        if sniff::first_line(&got.raw).starts_with(first_line) {
            return got.raw.to_vec();
        }
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_2xx_to_an_early_request_that_left_behind_the_uas_final_is_a_finding() {
    let sim = Arc::new(SimulatedSignalingNetwork::new(1));
    let clock = Clock::test_at(0);
    let bob_end = EndpointSpec { addr: addr(BOB), role: Role::Callee };
    let core = MuxCore::bind_on(
        sim.as_ref(),
        vec![bob_end],
        Correlation::header("X-Loadgen-Id"),
        64,
        0,
        RECV,
        clock.clone(),
    )
    .await
    .unwrap();
    let losses = LossStore::new(true, None);
    let first_info = TargetedDrop::request("INFO", 1, DropDir::Outbound);
    let routing = CallRouting::new("tok-ahead").leg(addr(BOB), "bob");
    let net = core.network_tuned(routing, 0.0, true, 7, Some(first_info));
    let binder =
        call_binder(Arc::new(net.with_copy_tap(losses.clone())), (clock, RECV), false, &losses);
    let bob = binder.agent("bob", "127.0.0.1:47201").await;
    let peer = sim.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.unwrap();

    peer.send_to(&invite(), addr(BOB)).await.unwrap();
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").send().await;
    take(peer.as_ref(), "SIP/2.0 180").await;
    let mut info = uas
        .dialog()
        .send_request(InDialogMethod::Info)
        .try_send_with_request()
        .await
        .expect("the INFO leaves")
        .0;
    uas.respond(486, "Busy Here").await;
    let busy = take(peer.as_ref(), "SIP/2.0 486").await;
    peer.send_to(&ack(&busy), addr(BOB)).await.unwrap();
    uas.expect_ack().await;
    let resent = take(peer.as_ref(), "INFO ").await;
    peer.send_to(&answer(&resent, "200 OK"), addr(BOB)).await.unwrap();

    assert!(info.try_expect(200).await.is_err(), "bob's scripted expect fails on the verdict");
    let rules: Vec<String> =
        binder.rfc_findings(&[]).findings.into_iter().map(|f| f.rule).collect();
    assert_eq!(rules, [DIALOG_ENDED_ANSWERED]);
}

/// The caller's Call-ID is the key and names the run; an element that keeps
/// 64 characters of `<prefix>-<the caller's>` still carries it whole.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_call_id_key_names_its_run_and_outlives_a_64_character_bound() {
    let correlation = Correlation::call_id("^leg[0-9]+-(.+)$").unwrap();
    let nonce = "callfuzz-loadgen-1700000000000";
    let key = || call_key(&correlation, None, Some(nonce)).unwrap();
    let (one, other) = (key(), key());
    assert!(one.ends_with(nonce) && one != other, "{one} {other}");
    assert!(format!("leg12-{one}").len() <= 64, "{one}");
}

/// A leg that declares no Request-URI prefix is reached at the run's third
/// address under whatever user the SUT names, however long another leg rang
/// first.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_leg_told_apart_by_its_address_waits_out_another_that_rings() {
    let sim = Arc::new(SimulatedSignalingNetwork::new(1));
    let clock = Clock::test_at(0);
    let (caller, callee, third) = (47200, BOB, 47202);
    let callee_at = |port| EndpointSpec { addr: addr(port), role: Role::Callee };
    let correlation = Correlation::header("X-Loadgen-Id");
    let core = MuxCore::bind_on(
        sim.as_ref(),
        vec![callee_at(callee), callee_at(third)],
        correlation.clone(),
        64,
        0,
        RECV,
        clock.clone(),
    )
    .await
    .unwrap();
    let transport = MuxTransport {
        core: core.clone(),
        uac_addr: addr(caller),
        uas_addr: addr(callee),
        refer_addr: addr(third),
        correlation,
        recv_timeout: RECV,
        clock: clock.clone(),
    };
    let legs = [
        LegSpec { role: "bob", ruri_prefixes: &["bob"] },
        LegSpec { role: "bob2", ruri_prefixes: &[] },
    ];
    let net = Arc::new(core.network(call_routing(&transport, &legs, "tok-ahead")));
    let binder = call_binder(net, (clock, RECV), false, &LossStore::new(true, None));
    let _bob = binder.agent("bob", "127.0.0.1:47201").await;
    let bob2 = binder.agent("bob2", "127.0.0.1:47202").await;
    let peer = sim.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.unwrap();

    tokio::time::sleep(Duration::from_secs(200)).await;
    peer.send_to(&invite(), addr(third)).await.unwrap();
    let mut uas = bob2.receive("INVITE").await;
    uas.respond(486, "Busy Here").await;
    let busy = take(peer.as_ref(), "SIP/2.0 486").await;
    peer.send_to(&ack(&busy), addr(third)).await.unwrap();
    uas.expect_ack().await;
}
