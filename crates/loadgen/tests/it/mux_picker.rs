//! Several callee receivers on ONE mux socket under one call token: the call's
//! picker, handed each arriving leg, names the receiver that owns it. The legs
//! are sent out of the receivers' declaration order, so neither arrival nor
//! binding order routes them.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use b2bua_harness::settle_until;
use loadgen::{prefix_leg_picker, CallRouting, Correlation, EndpointSpec, LegInfo, MuxCore, Role};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use tokio::net::UdpSocket;

use crate::fake_rig::{addr, RECV};

/// Waits for the mux to count `count` deliveries, then asserts it counted no
/// more: a datagram is counted after its inbox took it, so a receiver may hold
/// its datagram before the count does.
async fn delivered_reaches(core: &MuxCore, count: u64) {
    settle_until(|| core.stats().delivered.load(Relaxed) >= count).await;
    assert_eq!(core.stats().delivered.load(Relaxed), count);
}

/// The leg-routing **injection API**: two receivers ("charlie", "dave") share
/// ONE socket under one call token. Call correlation (the token) finds the call;
/// a scenario-owned picker — handed the parsed leg — disambiguates which
/// receiver owns each arriving INVITE, here keyed on the Request-URI user. Proves
/// the "several endpoints on the same port" path the mux itself stays agnostic
/// to. (This is the primitive a future multi-REFER / re-route scenario builds on.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "slow lane: loadgen"]
async fn loadgen_mux_picker_disambiguates_shared_socket() {
    let uas = addr(6441);
    let core = MuxCore::bind(
        vec![EndpointSpec { addr: uas, role: Role::Callee }],
        Correlation::header("X-Loadgen-Id"),
        256,
        10,
        RECV,
        Clock::system(),
    )
    .await
    .unwrap();

    let token = "lgSHARED".to_string();
    let routing = CallRouting::new(token.clone())
        .leg(uas, "charlie")
        .leg(uas, "dave")
        .picker(uas, Arc::new(|leg: &LegInfo| leg.ruri_user().unwrap_or_default()));
    let net = core.network(routing);

    let ep_charlie = net.bind_udp(BindUdpOpts::new(uas, 256)).await.unwrap();
    let ep_dave = net.bind_udp(BindUdpOpts::new(uas, 256)).await.unwrap();

    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let invite = |who: &str, cid: &str| {
        format!(
            "INVITE sip:{who}@127.0.0.1 SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nCall-ID: {cid}@h\r\nX-Loadgen-Id: {token}\r\n\
             To: <sip:{who}@127.0.0.1>\r\nFrom: <sip:a@h>;tag=1\r\nCSeq: 1 INVITE\r\n\r\n"
        )
    };
    sender.send_to(invite("dave", "c-dave").as_bytes(), uas).await.unwrap();
    sender.send_to(invite("charlie", "c-charlie").as_bytes(), uas).await.unwrap();

    let got_charlie = tokio::time::timeout(RECV, ep_charlie.recv()).await.unwrap().unwrap();
    let got_dave = tokio::time::timeout(RECV, ep_dave.recv()).await.unwrap().unwrap();
    assert!(
        String::from_utf8_lossy(&got_charlie.raw).contains("sip:charlie@"),
        "charlie receiver got the wrong leg"
    );
    assert!(
        String::from_utf8_lossy(&got_dave.raw).contains("sip:dave@"),
        "dave receiver got the wrong leg"
    );
    delivered_reaches(&core, 2).await;
    assert_eq!(core.stats().orphan_no_header.load(Relaxed), 0);
    assert_eq!(core.stats().orphan_unknown_token.load(Relaxed), 0);

    drop(ep_charlie);
    drop(ep_dave);
    assert_eq!(core.registry_size(), 0, "shared-socket slot leaked after both receivers dropped");
}

/// The shared-callee **prefix** path (`prefix_leg_picker`): bob, bob2 AND charlie
/// share ONE socket under ONE call token — the two-tier demux the reroute+transfer
/// topology needs. Tier 1 (the token in `X-Loadgen-Id`) selects this call instance;
/// tier 2 (the R-URI-user prefix) tells the three legs apart, including a
/// per-call-suffixed transfer user (`sip:charlie-<tag>@…`) that still routes by its
/// "charlie" prefix (not onto "bob" via a shorter match). Proves bob1/bob2/charlie
/// need no per-leg socket — the primitive the driver wires for every call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "slow lane: loadgen"]
async fn loadgen_mux_prefix_picker_shares_callee_port() {
    let uas = addr(6443);
    let core = MuxCore::bind(
        vec![EndpointSpec { addr: uas, role: Role::Callee }],
        Correlation::header("X-Loadgen-Id"),
        256,
        10,
        RECV,
        Clock::system(),
    )
    .await
    .unwrap();

    let token = "lgSHAREDPFX".to_string();
    let routing = CallRouting::new(token.clone())
        .leg(uas, "bob")
        .leg(uas, "bob2")
        .leg(uas, "charlie")
        .picker(uas, prefix_leg_picker(["bob", "bob2", "charlie"]));
    let net = core.network(routing);

    let ep_bob = net.bind_udp(BindUdpOpts::new(uas, 256)).await.unwrap();
    let ep_bob2 = net.bind_udp(BindUdpOpts::new(uas, 256)).await.unwrap();
    let ep_charlie = net.bind_udp(BindUdpOpts::new(uas, 256)).await.unwrap();

    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let invite = |ruri_user: &str, cid: &str| {
        format!(
            "INVITE sip:{ruri_user}@127.0.0.1 SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nCall-ID: {cid}@h\r\n\
             X-Loadgen-Id: {token}\r\nTo: <sip:{ruri_user}@127.0.0.1>\r\n\
             From: <sip:a@h>;tag=1\r\nCSeq: 1 INVITE\r\n\r\n"
        )
    };
    sender.send_to(invite("charlie-7f3a", "c-charlie").as_bytes(), uas).await.unwrap();
    sender.send_to(invite("bob2", "c-bob2").as_bytes(), uas).await.unwrap();
    sender.send_to(invite("bob", "c-bob").as_bytes(), uas).await.unwrap();

    let got_bob = tokio::time::timeout(RECV, ep_bob.recv()).await.unwrap().unwrap();
    let got_bob2 = tokio::time::timeout(RECV, ep_bob2.recv()).await.unwrap().unwrap();
    let got_charlie = tokio::time::timeout(RECV, ep_charlie.recv()).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&got_bob.raw).contains("sip:bob@"), "bob got the wrong leg");
    assert!(String::from_utf8_lossy(&got_bob2.raw).contains("sip:bob2@"), "bob2 got the wrong leg");
    assert!(
        String::from_utf8_lossy(&got_charlie.raw).contains("sip:charlie-7f3a@"),
        "charlie got the wrong leg (suffixed transfer user must route by its prefix)"
    );
    delivered_reaches(&core, 3).await;
    assert_eq!(core.stats().orphan_no_header.load(Relaxed), 0);
    assert_eq!(core.stats().orphan_unknown_token.load(Relaxed), 0);

    drop(ep_bob);
    drop(ep_bob2);
    drop(ep_charlie);
    assert_eq!(core.registry_size(), 0, "shared-socket slot leaked after receivers dropped");
}
