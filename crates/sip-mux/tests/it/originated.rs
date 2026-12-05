//! Every dialog an endpoint opens is its own: the responses to a caller's
//! second call and to a request a called endpoint originates reach them, and
//! the final to an INVITE a called endpoint sent, on a dialog it opened or on
//! the leg it took, after the endpoint dropped is answered for it.

use std::sync::atomic::Ordering::Relaxed;

use sip_message::sniff::header_value;
use sip_mux::{CallRouting, Correlation, MuxNetwork};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};

use crate::wire::{
    ack_of_non_2xx, answer_and_hang_up, call_id, called, callers, first_line, in_dialog,
    invite_to_called, recv, response, silent, sut, Request, Scene,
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
/// answer. An INVITE is refused (`status` 300 or above) and `ep` ACKs the
/// refusal.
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
        assert!(status >= 300, "an INVITE these scenarios send is refused");
        ep.send_to(&ack_of_non_2xx(request, &answer), sut()).await.unwrap();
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
/// socket its final `status`; that final is returned.
async fn invite_of_a_dropped_called_endpoint(scene: &Scene, status: u16) -> Vec<u8> {
    let net = scene.core.network(CallRouting::new("5550803").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    bob.send_to(&originated("INVITE", "own@192.0.2.20", called()), sut()).await.unwrap();
    let taken = scene.sut_recv().await;
    drop((bob, net));
    let final_response = response(&taken, status, "s1");
    scene.sut_send(&final_response, called()).await;
    final_response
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

/// The request `method` a called endpoint sends in the dialog its INVITE on
/// Call-ID `call_id` opened, the system's 200 having tagged it `s1` and
/// named its Contact.
fn in_own_dialog(method: &str, cseq: u32, call_id: &str) -> Vec<u8> {
    let target = format!("sip:ua@{}", sut().ip());
    Request {
        method,
        ruri: &target,
        via: called(),
        call_id,
        cseq,
        from: "sip:5550801@192.0.2.10",
        to: "sip:5550900@192.0.2.1",
        to_tag: Some("s1"),
        extra: "",
    }
    .wire()
}

/// A called endpoint's own INVITE answered while the endpoint lives: it ACKs
/// the 200, hangs up and takes the BYE's 200, then drops. The live 200 ended
/// the INVITE's hold, so the 200 the system retransmits after the drop draws
/// neither ACK nor BYE from the mux.
#[tokio::test(start_paused = true)]
async fn a_called_endpoints_invite_answered_live_is_not_held_past_the_call() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let net = scene.core.network(CallRouting::new("5550807").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let own = "own3@192.0.2.20";
    bob.send_to(&originated("INVITE", own, called()), sut()).await.unwrap();
    let ok = response(&scene.sut_recv().await, 200, "s1");
    scene.sut_send(&ok, called()).await;
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("SIP/2.0 200"));
    bob.send_to(&in_own_dialog("ACK", 1, own), sut()).await.unwrap();
    assert!(first_line(&scene.sut_recv().await).starts_with("ACK "));
    bob.send_to(&in_own_dialog("BYE", 2, own), sut()).await.unwrap();
    let bye = scene.sut_recv().await;
    scene.sut_send(&response(&bye, 200, "s1"), called()).await;
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("SIP/2.0 200"));
    drop((bob, net));

    scene.sut_send(&ok, called()).await;
    assert!(silent(scene.sut.as_ref()).await, "the retransmitted 200 draws neither ACK nor BYE");
    let stats = scene.core.stats();
    assert_eq!(
        (stats.late_final_acked.load(Relaxed), stats.late_answer_ended.load(Relaxed)),
        (0, 0)
    );
}

/// A called endpoint re-INVITEs on the leg it took, the system answers it
/// and the call ends: the live 200 ended the re-INVITE's hold, so a late copy
/// of it after the endpoint dropped draws no ACK and no BYE from the mux.
/// `opens_a_dialog`: the endpoint first opens a dialog of its own.
async fn a_reinvite_answered_live_is_not_held_past_the_call(opens_a_dialog: bool) {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let (net, bob, invite, reinvite) =
        reinvited_on_its_taken_leg(&scene, "5550804", "leg@192.0.2.1", opens_a_dialog).await;
    let ok = response(&reinvite, 200, "s1");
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

#[tokio::test(start_paused = true)]
async fn a_called_endpoints_reinvite_on_its_taken_leg_is_not_held_past_the_call() {
    a_reinvite_answered_live_is_not_held_past_the_call(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_reinvite_after_a_dialog_of_its_own_is_not_held_past_the_call() {
    a_reinvite_answered_live_is_not_held_past_the_call(true).await;
}

/// The called endpoint of the call on `key` takes the system's INVITE on
/// Call-ID `leg`, answers it and takes its ACK, then re-INVITEs on that leg
/// (CSeq 7). `opens_a_dialog`: before it answers, it opens a dialog of its
/// own (an OPTIONS the system answers). Returns the call's network, the
/// endpoint, the system's INVITE and the re-INVITE as the system took it.
async fn reinvited_on_its_taken_leg(
    scene: &Scene,
    key: &str,
    leg: &str,
    opens_a_dialog: bool,
) -> (MuxNetwork, Box<dyn UdpEndpoint>, Vec<u8>, Vec<u8>) {
    let net = scene.core.network(CallRouting::new(key).leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let invite = invite_to_called(key, key, leg, &format!("X-Corr: {key}\r\n"));
    scene.sut_send(&invite, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), leg);
    if opens_a_dialog {
        let options = originated("OPTIONS", "probe@192.0.2.20", called());
        answered(scene, bob.as_ref(), &options, 200).await;
    }
    bob.send_to(&response(&invite, 200, "e1"), sut()).await.unwrap();
    assert!(first_line(&scene.sut_recv().await).starts_with("SIP/2.0 200"));
    scene.sut_send(&in_dialog(&invite, "ACK", 1, "e1", sut()), called()).await;
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("ACK "));
    bob.send_to(&from_called(&invite, "INVITE", 7, "e1"), sut()).await.unwrap();
    let reinvite = scene.sut_recv().await;
    (net, bob, invite, reinvite)
}

/// The branch of `request`'s top Via.
fn branch(request: &[u8]) -> Option<String> {
    let via = header_value(request, "Via")?;
    via.split("branch=").nth(1).map(|b| b.split(';').next().unwrap_or(b).to_string())
}

/// RFC 3261 §17.1.1.3 on the leg a called endpoint took: it re-INVITEs, then
/// hangs up before the re-INVITE's final came and drops; the system answers
/// the BYE, then ends the pending re-INVITE with a 487 (§15.1.2). The 487 is
/// ACKed for the endpoint on the re-INVITE's Request-URI and branch, and its
/// retransmission draws the same ACK.
#[tokio::test(start_paused = true)]
async fn a_reinvite_on_a_taken_leg_refused_after_the_endpoint_dropped_is_acked() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let (net, bob, invite, reinvite) =
        reinvited_on_its_taken_leg(&scene, "5550805", "leg@192.0.2.1", false).await;
    bob.send_to(&from_called(&invite, "BYE", 8, "e1"), sut()).await.unwrap();
    let bye = scene.sut_recv().await;
    scene.sut_send(&response(&bye, 200, "e1"), called()).await;
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("SIP/2.0 200"));
    drop((bob, net));

    let terminated = response(&reinvite, 487, "e1");
    scene.sut_send(&terminated, called()).await;
    let ack = scene.sut_recv().await;
    assert_eq!(first_line(&ack), format!("ACK sip:ua@{} SIP/2.0", sut()));
    assert_eq!(
        (branch(&ack), call_id(&ack), header_value(&ack, "CSeq")),
        (branch(&reinvite), "leg@192.0.2.1".to_string(), Some("7 ACK".to_string()))
    );
    assert!(header_value(&ack, "To").unwrap().ends_with(";tag=f-leg"));
    scene.sut_send(&terminated, called()).await;
    assert_eq!(scene.sut_recv().await, ack, "the retransmitted 487 draws the same ACK");
    let stats = scene.core.stats();
    assert_eq!(stats.late_final_acked.load(Relaxed), 2);
    assert_eq!(scene.orphans(), 0, "{:?}", stats.samples());
}

/// RFC 3261 §13.2.2.4 on the leg a called endpoint took: it re-INVITEs and
/// drops before the re-INVITE's final came; the system's 200 after the drop
/// is ACKed at the 200's Contact, and the dialog, which no endpoint holds, is
/// ended by a BYE whose 200 the mux absorbs.
#[tokio::test(start_paused = true)]
async fn a_reinvite_on_a_taken_leg_answered_after_the_endpoint_dropped_is_acked_and_ended() {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let (net, bob, _, reinvite) =
        reinvited_on_its_taken_leg(&scene, "5550806", "leg2@192.0.2.1", false).await;
    drop((bob, net));

    scene.sut_send(&response(&reinvite, 200, "e1"), called()).await;
    let ack = scene.sut_recv().await;
    let bye = scene.sut_recv().await;
    let contact = format!("sip:ua@{}", sut());
    assert!(first_line(&ack).starts_with(&format!("ACK {contact} ")), "{}", first_line(&ack));
    assert!(first_line(&bye).starts_with(&format!("BYE {contact} ")), "{}", first_line(&bye));
    assert_eq!(
        (header_value(&ack, "CSeq"), header_value(&bye, "CSeq")),
        (Some("7 ACK".to_string()), Some("8 BYE".to_string()))
    );
    for request in [&ack, &bye] {
        assert_eq!(call_id(request), "leg2@192.0.2.1");
        assert!(header_value(request, "From").unwrap().ends_with(";tag=e1"));
        assert!(header_value(request, "To").unwrap().ends_with(";tag=f-leg2"));
    }
    scene.sut_send(&response(&bye, 200, "f-leg2"), called()).await;
    assert!(silent(scene.sut.as_ref()).await, "the BYE's 200 draws nothing");
    let stats = scene.core.stats();
    assert_eq!(stats.late_answer_ended.load(Relaxed), 1);
    assert_eq!(scene.orphans(), 0, "{:?}", stats.samples());
}
