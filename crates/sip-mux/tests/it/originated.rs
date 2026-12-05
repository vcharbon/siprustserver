//! Every dialog an endpoint opens is its own: the responses to a caller's
//! second call and to a request a called endpoint originates reach them, and
//! the final to a called endpoint's INVITE after the endpoint dropped is
//! answered for it.

use std::sync::atomic::Ordering::Relaxed;

use sip_message::sniff::header_value;
use sip_mux::{CallRouting, Correlation};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};

use crate::wire::{
    answer_and_hang_up, call_id, called, callers, first_line, in_dialog, invite_to_called, recv,
    response, silent, sut, Request, Scene,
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

/// The request `method` the called side sends in the dialog the system's
/// `invite` opened, `tag` the called side's own tag.
fn from_called(invite: &[u8], method: &str, cseq: u32, tag: &str) -> Vec<u8> {
    let field = |name| header_value(invite, name).expect("a header the INVITE carries");
    format!(
        "{method} sip:ua@{sut} SIP/2.0\r\nVia: SIP/2.0/UDP {called};branch=z9hG4bK-{method}{cseq}-called\r\n\
         Max-Forwards: 70\r\nContact: <sip:ua@{called}>\r\nCall-ID: {call_id}\r\nFrom: {from};tag={tag}\r\n\
         To: {to}\r\nCSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n",
        sut = sut(),
        called = called(),
        call_id = field("Call-ID"),
        from = field("To"),
        to = field("From"),
    )
    .into_bytes()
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

/// A called endpoint sends an INVITE of its own and drops before its final
/// came: the system takes the INVITE and, after the drop, sends the called
/// socket its final `status` with the system's Contact; that final is
/// returned.
async fn invite_of_a_dropped_called_endpoint(scene: &Scene, status: u16) -> Vec<u8> {
    let net = scene.core.network(CallRouting::new("5550803").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    bob.send_to(&originated("INVITE", "own@192.0.2.20", called()), sut()).await.unwrap();
    let taken = scene.sut_recv().await;
    drop((bob, net));
    let final_response = with_systems_contact(response(&taken, status, "s1"));
    scene.sut_send(&final_response, called()).await;
    final_response
}

/// `response` carrying the system's Contact, as a 2xx to an INVITE does.
fn with_systems_contact(response: Vec<u8>) -> Vec<u8> {
    let text = String::from_utf8(response).unwrap();
    let contact = format!("Contact: <sip:ua@{}>\r\nContent-Length", sut());
    text.replace("Content-Length", &contact).into_bytes()
}

/// RFC 3261 §17.1.1.3: the INVITE client transaction of a called endpoint
/// outlives the endpoint. A 486 arriving after the endpoint dropped is ACKed
/// to the system, and its retransmission draws the same ACK again.
#[tokio::test(start_paused = true)]
async fn a_called_endpoints_invite_refused_after_it_dropped_is_acked() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let busy = invite_of_a_dropped_called_endpoint(&scene, 486).await;
    let ack = scene.sut_recv().await;
    assert!(first_line(&ack).starts_with("ACK sip:5550900@192.0.2.1 "), "{}", first_line(&ack));
    assert_eq!(
        (call_id(&ack), header_value(&ack, "CSeq")),
        ("own@192.0.2.20".to_string(), Some("1 ACK".to_string()))
    );
    scene.sut_send(&busy, called()).await;
    assert_eq!(scene.sut_recv().await, ack, "the retransmitted 486 draws the same ACK");
    let stats = scene.core.stats();
    assert_eq!(stats.late_final_acked.load(Relaxed), 2);
    assert_eq!(scene.orphans(), 0, "{:?}", stats.samples());
}

/// RFC 3261 §13.2.2.4: a 2xx to a called endpoint's INVITE arriving after the
/// endpoint dropped is ACKed, and the dialog it opened, which no endpoint
/// holds, is ended by a BYE whose 200 the mux absorbs.
#[tokio::test(start_paused = true)]
async fn a_called_endpoints_invite_answered_after_it_dropped_is_acked_and_ended() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    invite_of_a_dropped_called_endpoint(&scene, 200).await;
    let ack = scene.sut_recv().await;
    assert_eq!(
        (first_line(&ack).split(' ').next(), header_value(&ack, "CSeq")),
        (Some("ACK"), Some("1 ACK".to_string()))
    );
    let bye = scene.sut_recv().await;
    assert_eq!(
        (first_line(&bye).split(' ').next(), call_id(&bye), header_value(&bye, "CSeq")),
        (Some("BYE"), "own@192.0.2.20".to_string(), Some("2 BYE".to_string()))
    );
    scene.sut_send(&response(&bye, 200, "s1"), called()).await;
    assert!(silent(scene.sut.as_ref()).await, "the BYE's 200 draws nothing");
    let stats = scene.core.stats();
    assert_eq!(stats.late_answer_ended.load(Relaxed), 1);
    assert_eq!(scene.orphans(), 0, "{:?}", stats.samples());
}

/// A called endpoint that opened a dialog of its own (an OPTIONS) re-INVITEs
/// on the leg it took, the system answers it and the call ends: the endpoint
/// holds no INVITE of a dialog it did not open, so a late copy of that 200
/// after the endpoint dropped draws no ACK and no BYE from the mux.
#[tokio::test(start_paused = true)]
async fn a_called_endpoints_reinvite_on_its_taken_leg_is_not_held_past_the_call() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let net = scene.core.network(CallRouting::new("5550804").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let invite = invite_to_called("5550804", "5550804", "leg@192.0.2.1", "X-Corr: 5550804\r\n");
    scene.sut_send(&invite, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), "leg@192.0.2.1");
    answered(&scene, bob.as_ref(), &originated("OPTIONS", "probe@192.0.2.20", called()), 200).await;
    bob.send_to(&response(&invite, 200, "e1"), sut()).await.unwrap();
    scene.sut_recv().await;
    scene.sut_send(&in_dialog(&invite, "ACK", 1, "e1", sut()), called()).await;
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("ACK "));

    bob.send_to(&from_called(&invite, "INVITE", 7, "e1"), sut()).await.unwrap();
    let taken = scene.sut_recv().await;
    let ok = with_systems_contact(response(&taken, 200, "s1"));
    scene.sut_send(&ok, called()).await;
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("SIP/2.0 200"));
    bob.send_to(&from_called(&invite, "ACK", 7, "e1"), sut()).await.unwrap();
    assert!(first_line(&scene.sut_recv().await).starts_with("ACK "));
    bob.send_to(&from_called(&invite, "BYE", 8, "e1"), sut()).await.unwrap();
    let bye = scene.sut_recv().await;
    scene.sut_send(&response(&bye, 200, "e1"), called()).await;
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("SIP/2.0 200"));
    drop((bob, net));

    scene.sut_send(&ok, called()).await;
    assert!(silent(scene.sut.as_ref()).await, "the late 200 draws neither ACK nor BYE");
    let stats = scene.core.stats();
    assert_eq!(
        (stats.late_final_acked.load(Relaxed), stats.late_answer_ended.load(Relaxed)),
        (0, 0)
    );
}
