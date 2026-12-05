//! A request that reaches no known dialog: an orphan, unanswered, by
//! default; delivered to the live call its key names where the mux routes
//! by key; refused as a UA that knows no such call refuses it where the mux
//! refuses what reaches no call.

use sip_message::sniff::{header_value, to_tag};
use sip_mux::{CallRouting, Correlation};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::wire::{called, first_line, invite_to_called, recv, silent, sut, Request, Scene};

/// An OPTIONS outside any dialog for the number `user`, on `call_id`.
fn options_to(user: &str, call_id: &str) -> Vec<u8> {
    let uri = format!("sip:{user}@{}", called());
    Request {
        method: "OPTIONS",
        ruri: &uri,
        via: sut(),
        call_id,
        cseq: 1,
        from: "sip:5550199@192.0.2.1",
        to: &uri,
        to_tag: None,
        extra: "",
    }
    .wire()
}

/// A BYE inside a dialog on `call_id` that no call holds, to `user`.
fn bye_in_unknown_dialog(user: &str, call_id: &str) -> Vec<u8> {
    let uri = format!("sip:{user}@{}", called());
    Request {
        method: "BYE",
        ruri: &uri,
        via: sut(),
        call_id,
        cseq: 2,
        from: "sip:5550199@192.0.2.1",
        to: &uri,
        to_tag: Some("gone"),
        extra: "",
    }
    .wire()
}

/// The ACK of the non-2xx `refused` to `invite`, on the INVITE's branch.
fn ack_of(invite: &[u8], refused: &[u8]) -> Vec<u8> {
    crate::wire::ack_of_non_2xx(invite, refused)
}

/// By default an OPTIONS on a new Call-ID bearing a live call's key reaches
/// no call: an orphan, answered with nothing.
#[tokio::test(start_paused = true)]
async fn a_request_outside_any_dialog_bearing_a_live_key_is_an_orphan_by_default() {
    let scene = Scene::new(Correlation::to_user()).await;
    let net = scene.core.network(CallRouting::new("5550401").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();

    scene.sut_send(&options_to("5550401", "opt-401@192.0.2.1"), called()).await;
    assert!(silent(bob.as_ref()).await);
    assert!(silent(scene.sut.as_ref()).await);
    assert_eq!(scene.orphans(), 1);
}

/// Routed by key, the OPTIONS reaches the call whose key it bears, and its
/// retransmission on the same Call-ID reaches it again; one bearing a key no
/// call holds stays an orphan.
#[tokio::test(start_paused = true)]
async fn routed_by_key_a_request_outside_any_dialog_reaches_the_call_its_key_names() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene.core.route_by_key();
    let net = scene.core.network(CallRouting::new("5550402").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();

    let options = options_to("5550402", "opt-402@192.0.2.1");
    scene.sut_send(&options, called()).await;
    assert_eq!(recv(bob.as_ref()).await, options);
    scene.sut_send(&options, called()).await;
    assert_eq!(recv(bob.as_ref()).await, options);
    assert_eq!(scene.orphans(), 0);

    scene.sut_send(&options_to("5550409", "opt-409@192.0.2.1"), called()).await;
    assert!(silent(bob.as_ref()).await);
    assert_eq!(scene.orphans(), 1);
}

/// By default an INVITE no call takes draws nothing.
#[tokio::test(start_paused = true)]
async fn an_invite_no_call_takes_draws_nothing_by_default() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene
        .sut_send(&invite_to_called("5550403", "5550403", "inv-403@192.0.2.1", ""), called())
        .await;
    assert!(silent(scene.sut.as_ref()).await);
    assert_eq!(scene.orphans(), 1);
}

/// Refusing what reaches no call, the mux answers an INVITE no call takes
/// 404, its retransmission the same 404 with the same tag, the ACK of it
/// nothing, and a request inside a dialog it does not know 481; each is
/// still an orphan.
#[tokio::test(start_paused = true)]
async fn refusing_what_reaches_no_call_answers_as_a_ua_knowing_no_such_call() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene.core.refuse_uncorrelated();
    let invite = invite_to_called("5550404", "5550404", "inv-404@192.0.2.1", "");

    scene.sut_send(&invite, called()).await;
    let refused = scene.sut_recv().await;
    assert_eq!(first_line(&refused), "SIP/2.0 404 Not Found");
    assert!(!to_tag(&refused).is_empty(), "a UAS response carries a To tag");
    assert_eq!(header_value(&refused, "CSeq").as_deref(), Some("1 INVITE"));
    scene.sut_send(&invite, called()).await;
    assert_eq!(scene.sut_recv().await, refused, "the same 404 again");

    scene.sut_send(&ack_of(&invite, &refused), called()).await;
    assert!(silent(scene.sut.as_ref()).await, "an ACK draws nothing");

    scene.sut_send(&bye_in_unknown_dialog("5550404", "bye-404@192.0.2.1"), called()).await;
    let gone = scene.sut_recv().await;
    assert_eq!(first_line(&gone), "SIP/2.0 481 Call/Transaction Does Not Exist");
    assert_eq!(header_value(&gone, "CSeq").as_deref(), Some("2 BYE"));
    assert_eq!(scene.orphans(), 4);
}

/// Refusing what reaches no call and routing by key, a request bearing a
/// live call's key reaches the call and is refused nothing.
#[tokio::test(start_paused = true)]
async fn a_request_a_live_call_takes_by_key_is_never_refused() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene.core.route_by_key();
    scene.core.refuse_uncorrelated();
    let net = scene.core.network(CallRouting::new("5550405").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();

    let options = options_to("5550405", "opt-405@192.0.2.1");
    scene.sut_send(&options, called()).await;
    assert_eq!(recv(bob.as_ref()).await, options);
    assert!(silent(scene.sut.as_ref()).await);
    assert_eq!(scene.orphans(), 0);
}
