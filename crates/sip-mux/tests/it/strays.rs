//! A request that reaches no known dialog: an orphan, unanswered, by
//! default; delivered to the live call its key names where the mux routes
//! by key; refused as a UA that knows no such call refuses it where the mux
//! refuses what reaches no call.

use sip_message::sniff::{header_value, to_tag};
use sip_mux::{CallRouting, Correlation, MuxNetwork};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};

use crate::wire::{
    answer_and_hang_up, call_id, called, first_line, in_dialog, invite_to_called, recv, silent,
    sut, Request, Scene,
};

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

/// The first call on `number` taken, answered, hung up by the system and
/// released clean, then the next call bound on `number`: the first call's
/// INVITE, the next call's network and its endpoint.
async fn released_then_next(
    scene: &Scene,
    number: &str,
    call: &str,
) -> (Vec<u8>, MuxNetwork, Box<dyn UdpEndpoint>) {
    let first = scene.core.network(CallRouting::new(number).leg(called(), "bob"));
    let bob = first.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let invite = invite_to_called(number, number, call, "");
    scene.sut_send(&invite, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&invite));
    answer_and_hang_up(scene, bob.as_ref(), &invite).await;
    first.release_keys(true);
    drop((bob, first));
    let next = scene.core.network(CallRouting::new(number).leg(called(), "dave"));
    let dave = next.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("released clean");
    (invite, next, dave)
}

/// Routed by key and refusing, a request inside the dialog of a call released
/// clean reaches no next call on its number and draws a 481, and a request
/// outside any dialog on the released Call-ID reaches none either.
#[tokio::test(start_paused = true)]
async fn a_request_on_a_released_call_id_reaches_no_next_call_on_its_number() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene.core.route_by_key();
    scene.core.refuse_uncorrelated();
    let (invite, _next, dave) = released_then_next(&scene, "5550408", "inv-408@192.0.2.1").await;
    let before = scene.orphans();

    scene.sut_send(&in_dialog(&invite, "OPTIONS", 3, "e1", sut()), called()).await;
    assert!(silent(dave.as_ref()).await, "a request of the released call reached the next call");
    assert_eq!(first_line(&scene.sut_recv().await), "SIP/2.0 481 Call/Transaction Does Not Exist");
    scene.sut_send(&options_to("5550408", &call_id(&invite)), called()).await;
    assert!(silent(dave.as_ref()).await, "a request on the released Call-ID reached the next call");
    assert_eq!(scene.orphans(), before + 2);
}

/// Routed by key and refusing, the BYE of a released call sent again, before
/// and after a later request of that call, is answered by the call's
/// hold-back and never reaches the next call on its number.
#[tokio::test(start_paused = true)]
async fn a_bye_of_a_released_call_sent_again_meets_its_hold_back_and_never_the_next_call() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene.core.route_by_key();
    scene.core.refuse_uncorrelated();
    let (invite, _next, dave) = released_then_next(&scene, "5550411", "inv-411@192.0.2.1").await;
    let bye = in_dialog(&invite, "BYE", 2, "e1", sut());

    scene.sut_send(&bye, called()).await;
    assert_eq!(first_line(&scene.sut_recv().await), "SIP/2.0 200 OK", "the hold-back answers it");
    assert!(silent(dave.as_ref()).await);
    scene.sut_send(&in_dialog(&invite, "OPTIONS", 3, "e1", sut()), called()).await;
    assert_eq!(first_line(&scene.sut_recv().await), "SIP/2.0 481 Call/Transaction Does Not Exist");
    scene.sut_send(&bye, called()).await;
    assert_eq!(first_line(&scene.sut_recv().await), "SIP/2.0 200 OK", "the hold-back again");
    assert!(silent(dave.as_ref()).await, "the first call's BYE reached the next call");
}

/// Routed by key and refusing, the ACK of the 404 the mux sent for an INVITE
/// no call took reaches no call bound on its key since.
#[tokio::test(start_paused = true)]
async fn the_ack_of_a_refused_invite_reaches_no_call_bound_on_its_key_since() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene.core.route_by_key();
    scene.core.refuse_uncorrelated();
    let invite = invite_to_called("5550406", "5550406", "inv-406@192.0.2.1", "");
    scene.sut_send(&invite, called()).await;
    let refused = scene.sut_recv().await;
    assert_eq!(first_line(&refused), "SIP/2.0 404 Not Found");

    let net = scene.core.network(CallRouting::new("5550406").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    scene.sut_send(&ack_of(&invite, &refused), called()).await;
    assert!(
        silent(bob.as_ref()).await,
        "the ACK of the mux's own 404 reached the call bound since"
    );
    assert!(silent(scene.sut.as_ref()).await, "an ACK draws nothing");
}

/// Routed by key and refusing, a request inside a dialog on a Call-ID no
/// call ever held reaches no call bound on its key and draws a 481.
#[tokio::test(start_paused = true)]
async fn a_request_inside_a_dialog_no_call_held_reaches_no_call_bound_on_its_key() {
    let scene = Scene::new(Correlation::to_user()).await;
    scene.core.route_by_key();
    scene.core.refuse_uncorrelated();
    let net = scene.core.network(CallRouting::new("5550412").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();

    scene.sut_send(&bye_in_unknown_dialog("5550412", "never-412@192.0.2.1"), called()).await;
    assert!(silent(bob.as_ref()).await, "a request inside an unknown dialog reached the call");
    assert_eq!(first_line(&scene.sut_recv().await), "SIP/2.0 481 Call/Transaction Does Not Exist");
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
