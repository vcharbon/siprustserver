//! The `id` of a relayed NOTIFY with none (RFC 3515 §2.4.6). A NOTIFY naming
//! no `id` reports the first REFER its receiver took on the dialog it rides;
//! each side of the B2BUA counts its own dialog's REFERs. Where a service
//! answered the transferor's first REFER itself, the transferor's relayed
//! REFER is the transferee's first and not the transferor's: the relayed
//! NOTIFY names it by the CSeq the transferor gave it. Where the relayed
//! REFER is the first on both dialogs, the NOTIFY leaves as it came.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::agent::{Agent, Dialog, ServerTxn};
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

const REFER_TO_BARRED: &str = "<sip:barred@example.com>";
const REFER_TO_CHARLIE: &str = "<sip:charlie@example.com>";

/// One rule: a REFER from the callee whose Refer-To names the barred target
/// is answered 403 by the service; any other REFER relays.
mod barring {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use call::Direction;
    use sip_message::header::HeaderName;

    fn names_barred_target(ctx: &RuleContext) -> bool {
        ctx.request()
            .and_then(|r| r.raw(HeaderName::ReferTo).next())
            .is_some_and(|to| to == super::REFER_TO_BARRED)
    }

    fn refuse(_ctx: &RuleContext) -> Option<RuleHandleResult> {
        Some(RuleHandleResult::new(vec![RuleAction::Respond {
            status: 403,
            reason: "Forbidden".into(),
            body: vec![],
            content_type: None,
        }]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "barring-refer",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request()
                .method("REFER")
                .direction(Direction::FromB)
                .filter(names_barred_target),
            handle: refuse,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn service_def() -> ServiceDef {
        ServiceDef { id: "barring", init, rules }
    }
}

fn decision(bob_port: u16) -> Arc<ScriptedDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_to("127.0.0.1", bob_port)))
            .build(),
    )
}

/// The raw `Event` line of the NOTIFY `txn` took.
fn event_line(txn: &ServerTxn) -> String {
    txn.request().raw(HeaderName::Event).next().expect("the NOTIFY states an Event").to_string()
}

/// Alice reports the REFER she took, the first on her dialog, by two NOTIFYs
/// naming no `id`; Bob answers each 200, and the `Event` line each reached
/// him with is returned in order.
async fn alice_reports_her_first_refer(alice_dialog: &mut Dialog, bob: &Agent) -> Vec<String> {
    let mut seen = Vec::new();
    for (state, frag) in [
        ("active;expires=60", "SIP/2.0 100 Trying\r\n"),
        ("terminated;reason=noresource", "SIP/2.0 200 OK\r\n"),
    ] {
        let mut notify = alice_dialog
            .send_request(InDialogMethod::Notify)
            .with_header("Event", "refer")
            .with_header("Subscription-State", state)
            .with_header("Content-Type", "message/sipfrag;version=2.0")
            .with_sdp(frag)
            .send()
            .await;
        let mut bob_notify = bob.receive("NOTIFY").await;
        seen.push(event_line(&bob_notify));
        bob_notify.respond(200, "OK").await;
        notify.expect(200).await;
    }
    seen
}

/// The service answers Bob's first REFER 403; his second relays and is the
/// first Alice takes. Alice's NOTIFYs name no `id`, which on Bob's dialog
/// would name the refused REFER: they reach him naming his second REFER by
/// its CSeq.
#[tokio::test(start_paused = true)]
async fn a_notify_naming_no_id_names_the_relayed_refer_after_a_local_answer() {
    let h = Harness::new("refer-id-after-local-answer");
    let alice = h.agent("alice", "127.0.0.1:5908").await;
    let bob = h.agent("bob", "127.0.0.1:5909").await;
    let b2bua = B2buaSut::builder(decision(5909))
        .services(vec![barring::service_def()])
        .start(&h, "b2bua", "127.0.0.1:5910")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut barred = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", REFER_TO_BARRED)
        .send()
        .await;
    barred.expect(403).await;

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", REFER_TO_CHARLIE)
        .send()
        .await;
    let second = bob_dialog.local_cseq();
    let mut alice_refer = alice.receive("REFER").await;
    alice_refer.respond(202, "Accepted").await;
    refer.expect(202).await;

    let seen = alice_reports_her_first_refer(&mut alice_dialog, &bob).await;
    let named = format!("refer;id={second}");
    assert_eq!(seen, [named.clone(), named], "each NOTIFY names Bob's second REFER");

    let mut alice_bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    let _ = h.finish().await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
}

/// Bob's first REFER relays and is Alice's first: her NOTIFYs naming no `id`
/// reach him as they came.
#[tokio::test(start_paused = true)]
async fn a_notify_naming_no_id_leaves_as_it_came_when_both_dialogs_first_refer_is_one() {
    let h = Harness::new("refer-id-first-on-both");
    let alice = h.agent("alice", "127.0.0.1:5916").await;
    let bob = h.agent("bob", "127.0.0.1:5917").await;
    let b2bua = B2buaSut::builder(decision(5917))
        .services(vec![barring::service_def()])
        .start(&h, "b2bua", "127.0.0.1:5918")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", REFER_TO_CHARLIE)
        .send()
        .await;
    let mut alice_refer = alice.receive("REFER").await;
    alice_refer.respond(202, "Accepted").await;
    refer.expect(202).await;

    let seen = alice_reports_her_first_refer(&mut alice_dialog, &bob).await;
    assert_eq!(seen, ["refer", "refer"], "each NOTIFY names no id");

    let mut alice_bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    let _ = h.finish().await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
}
