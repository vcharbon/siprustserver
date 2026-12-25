//! RFC 4412 §4.3: a request requiring `resource-priority` is refused 420 only
//! by a UA that does not support the extension. The back-to-back UA classifies
//! a call on its `Resource-Priority` and relays the header, so it accepts the
//! requirement from either party, in a dialog or out of one, and names the
//! extension in the `Supported` of its own answer to an OPTIONS (§4.4). The
//! requirement is met by the stack: the peer gets the header without `Require`.

use b2bua::admission::Class;
use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog};
use sip_message::generators::{InDialogMethod, OutOfDialogMethod};
use sip_message::header::HeaderName;
use sip_message::SipRequest;

const TAG: &str = "resource-priority";

fn request_values(req: &SipRequest, name: HeaderName) -> Vec<String> {
    req.raw(name).map(str::to_string).collect()
}

/// `req`, as the peer receives it, states `priority` and requires nothing.
#[track_caller]
fn assert_relayed(req: &SipRequest, priority: &str) {
    assert_eq!(request_values(req, HeaderName::ResourcePriority), [priority]);
    assert!(request_values(req, HeaderName::Require).is_empty(), "the stack met the requirement");
}

/// Alice's INVITE of `priority`, requiring the extension where `required`, is
/// answered by bob: the confirmed call, each party's own dialog.
async fn answered(s: &B2buaScene, priority: &str, required: bool) -> (Dialog, Dialog) {
    let invite =
        s.alice.invite(&s.bob).with_sdp(OFFER_SDP).with_header("Resource-Priority", priority);
    let invite = if required { invite.with_header("Require", TAG) } else { invite };
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_relayed(uas.request(), priority);
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let alice = call.ack().await;
    s.bob.receive("ACK").await;
    (alice, uas.dialog())
}

/// Alice hangs up; the call leaves its one CDR and is fully reaped.
async fn hang_up(s: B2buaScene, alice: &mut Dialog) {
    s.hangup(alice).await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one call, one CDR");
    let _report = s.finish().await;
}

/// An INVITE of `priority` requiring the extension is a call of `class`,
/// admitted and completed.
async fn completes(name: &str, priority: &str, class: Class) {
    let s = B2buaScene::new(name).await;
    let (mut alice, _bob) = answered(&s, priority, true).await;
    assert_eq!(s.b2bua.new_calls().accepted(class), 1, "admitted as {class:?}");
    hang_up(s, &mut alice).await;
}

#[tokio::test(start_paused = true)]
async fn an_emergency_invite_requiring_resource_priority_completes() {
    completes("require-rp-emergency", "esnet.0", Class::Emergency).await;
}

#[tokio::test(start_paused = true)]
async fn a_normal_invite_requiring_resource_priority_completes() {
    completes("require-rp-normal", "esnet.3", Class::Normal).await;
}

/// `dialog`'s INFO requiring the extension reaches `peer`, whose 200 comes back.
async fn info_is_relayed(dialog: &mut Dialog, peer: &Agent) {
    let mut info = dialog
        .send_request(InDialogMethod::Info)
        .with_header("Require", TAG)
        .with_header("Resource-Priority", "esnet.0")
        .send()
        .await;
    let mut taken = peer.receive("INFO").await;
    assert_relayed(taken.request(), "esnet.0");
    taken.respond(200, "OK").await;
    info.expect(200).await;
}

#[tokio::test(start_paused = true)]
async fn an_in_dialog_request_requiring_resource_priority_reaches_the_peer() {
    let s = B2buaScene::new("require-rp-in-dialog").await;
    let (mut alice, mut bob) = answered(&s, "esnet.0", false).await;
    info_is_relayed(&mut alice, &s.bob).await;
    info_is_relayed(&mut bob, &s.alice).await;
    hang_up(s, &mut alice).await;
}

#[tokio::test(start_paused = true)]
async fn the_stacks_own_options_answer_supports_resource_priority() {
    let s = B2buaScene::new("require-rp-options").await;
    let ok = s
        .alice
        .request(OutOfDialogMethod::Options, &s.bob)
        .with_header("Require", TAG)
        .through(s.b2bua.addr)
        .send()
        .await
        .expect(200)
        .await;
    let supported: Vec<&str> =
        ok.raw(HeaderName::Supported).flat_map(|line| line.split(',')).map(str::trim).collect();
    assert_eq!(supported, ["100rel", TAG]);
    let _report = s.finish().await;
}
