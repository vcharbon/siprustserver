//! A call's legs and its caller's first INVITE: by default a call that binds
//! a caller takes no leg before that caller's first INVITE; a call open from
//! its bind takes it.

use std::sync::atomic::Ordering::Relaxed;

use sip_mux::{CallRouting, Correlation};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};

use crate::wire::{
    ack_of_non_2xx, answer_and_hang_up, call_id, called, callers, first_line, invite_to_called,
    recv, response, silent, sut, Request, Scene,
};

const KEY: &str = "5550841";
const TO: &str = "5550100";

/// The call's caller and callee bound on `routing`; the caller registers
/// first, a request other than an INVITE, and takes its 200.
async fn caller_registered(
    scene: &Scene,
    routing: CallRouting,
) -> (Box<dyn UdpEndpoint>, Box<dyn UdpEndpoint>) {
    let net = scene.core.network(routing.leg(called(), "bob"));
    let alice = net.bind_udp(BindUdpOpts::new(callers(), 16)).await.unwrap();
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let register = Request {
        method: "REGISTER",
        ruri: "sip:192.0.2.1",
        via: callers(),
        call_id: "reg@192.0.2.10",
        cseq: 1,
        from: "sip:5550842@192.0.2.1",
        to: "sip:5550842@192.0.2.1",
        to_tag: None,
        extra: "",
    }
    .wire();
    alice.send_to(&register, sut()).await.unwrap();
    let taken = scene.sut_recv().await;
    scene.sut_send(&response(&taken, 200, "r1"), callers()).await;
    assert!(first_line(&recv(alice.as_ref()).await).starts_with("SIP/2.0 200"));
    (alice, bob)
}

/// A call open from its bind whose caller registered and placed no call yet
/// takes the leg the system dials on its key, which it answers and ends.
#[tokio::test(start_paused = true)]
async fn a_call_open_from_its_bind_takes_a_leg_before_its_callers_invite() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let (alice, bob) = caller_registered(&scene, CallRouting::new(KEY).open_from_bind()).await;
    let leg = invite_to_called(KEY, TO, "leg@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), "leg@192.0.2.1");
    answer_and_hang_up(&scene, bob.as_ref(), &leg).await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop((alice, bob));
    assert_eq!(scene.core.registry_size(), 0);
}

/// A call whose caller registered and placed no call yet takes no leg: the
/// one the system dials on its key is an `early` orphan. Once the caller sent
/// its INVITE (refused, ACKed), the leg's retransmission reaches the call,
/// which answers and ends it.
#[tokio::test(start_paused = true)]
async fn a_call_with_a_caller_takes_no_leg_before_its_callers_invite() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let (alice, bob) = caller_registered(&scene, CallRouting::new(KEY)).await;
    let leg = invite_to_called(KEY, TO, "leg@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert!(silent(bob.as_ref()).await, "a leg before the caller's INVITE");
    assert_eq!(scene.core.stats().orphan_early.load(Relaxed), 1);

    let invite = Request {
        method: "INVITE",
        ruri: "sip:5550841@192.0.2.1",
        via: callers(),
        call_id: "out@192.0.2.10",
        cseq: 1,
        from: "sip:5550199@192.0.2.10",
        to: "sip:5550841@192.0.2.1",
        to_tag: None,
        extra: "",
    }
    .wire();
    alice.send_to(&invite, sut()).await.unwrap();
    let taken = scene.sut_recv().await;
    scene.sut_send(&response(&taken, 486, "s1"), callers()).await;
    let busy = recv(alice.as_ref()).await;
    assert!(first_line(&busy).starts_with("SIP/2.0 486"));
    alice.send_to(&ack_of_non_2xx(&invite, &busy), sut()).await.unwrap();
    assert!(first_line(&scene.sut_recv().await).starts_with("ACK "));

    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), "leg@192.0.2.1");
    answer_and_hang_up(&scene, bob.as_ref(), &leg).await;
    assert_eq!(scene.orphans(), 1, "{:?}", scene.core.stats().samples());
    drop((alice, bob));
    assert_eq!(scene.core.registry_size(), 0);
}
