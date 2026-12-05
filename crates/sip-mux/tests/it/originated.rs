//! Every dialog an endpoint opens is its own: the responses to a caller's
//! second call and to a request a called endpoint originates reach them.

use sip_mux::{CallRouting, Correlation};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};

use crate::wire::{
    answer_and_hang_up, call_id, called, callers, first_line, in_dialog, invite_to_called, recv,
    response, sut, Request, Scene,
};

/// `ep`'s out-of-dialog request `method` to the system on Call-ID `call_id`,
/// from `via`.
fn originated(method: &str, call_id: &str, via: std::net::SocketAddr) -> Vec<u8> {
    Request {
        method,
        ruri: "sip:5550900@192.0.2.1",
        via,
        call_id,
        cseq: 1,
        from: "sip:5550801@192.0.2.10",
        to: "sip:5550900@192.0.2.1",
        to_tag: None,
        extra: "X-Corr: 5550801\r\n",
    }
    .wire()
}

/// `ep` sends `request` to the system, which answers `status`; `ep` takes the
/// answer, and ACKs it when `request` is an INVITE.
async fn answered(scene: &Scene, ep: &dyn UdpEndpoint, request: &[u8], status: u16) {
    ep.send_to(request, sut()).await.unwrap();
    let taken = scene.sut_recv().await;
    assert_eq!(call_id(&taken), call_id(request));
    scene.sut_send(&response(&taken, status, "s1"), ep.local_addr()).await;
    let answer = recv(ep).await;
    assert_eq!(
        (call_id(&answer), first_line(&answer).split(' ').nth(1).map(str::to_string)),
        (call_id(request), Some(status.to_string()))
    );
    if first_line(request).starts_with("INVITE ") {
        ep.send_to(&in_dialog(request, "ACK", 1, "s1", ep.local_addr()), sut()).await.unwrap();
        assert!(first_line(&scene.sut_recv().await).starts_with("ACK "));
    }
}

/// A caller places a call the system refuses, then a second call on a
/// Call-ID of its own, which the system refuses too: the second final reaches
/// the caller as the first did, never the orphans.
#[tokio::test(start_paused = true)]
async fn a_callers_second_call_draws_its_answer() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let net = scene.core.network(CallRouting::new("5550801"));
    let alice = net.bind_udp(BindUdpOpts::new(callers(), 16)).await.unwrap();
    answered(&scene, alice.as_ref(), &originated("INVITE", "first@192.0.2.10", callers()), 486)
        .await;
    answered(&scene, alice.as_ref(), &originated("INVITE", "second@192.0.2.10", callers()), 486)
        .await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop(alice);
    assert_eq!(scene.core.registry_size(), 0);
}

/// A called endpoint takes its call, then originates an OPTIONS out of
/// dialog: its 200 reaches the endpoint, never the orphans; the call then
/// ends.
#[tokio::test(start_paused = true)]
async fn a_request_a_called_endpoint_originates_draws_its_answer() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let net = scene.core.network(CallRouting::new("5550802").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let invite = invite_to_called("5550802", "5550802", "taken@192.0.2.1", "X-Corr: 5550802\r\n");
    scene.sut_send(&invite, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), "taken@192.0.2.1");
    answered(&scene, bob.as_ref(), &originated("OPTIONS", "probe@192.0.2.20", called()), 200).await;
    answer_and_hang_up(&scene, bob.as_ref(), &invite).await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop(bob);
    assert_eq!(scene.core.registry_size(), 0);
}
