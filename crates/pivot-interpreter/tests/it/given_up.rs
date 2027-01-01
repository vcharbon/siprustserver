//! A script given up while the system still works on its call: what the system
//! sends afterwards is answered, and each leg ends the call it holds as RFC
//! 3261 has it. The system side is two scripted agents (`two_sided`).

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use pivot_interpreter::Outcome;
use pivot_schema::bundle::Failure;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, ServerTxn};
use serde_json::{json, Value};

use crate::foreign_dialog::ScriptedSystem;
use crate::two_sided::{delay, document_of, run, SYSTEM_SDP};

/// What each `expect` waits at most; the script is given up at the first that
/// ran out.
const BUDGET_MS: u64 = 1000;

/// The two parties of a call and the two sides of the system.
struct Scene {
    h: Harness,
    alice: Agent,
    bob: Agent,
    front: Agent,
    back: Agent,
    system: ScriptedSystem,
}

impl Scene {
    async fn new(name: &str) -> Scene {
        let h = Harness::new(format!("pivot-given-up-{name}"));
        Scene {
            alice: h.agent("alice", "127.0.0.1:5260").await,
            bob: h.agent("bob", "127.0.0.1:5261").await,
            front: h.agent("front", "127.0.0.1:5262").await,
            back: h.agent("back", "127.0.0.1:5263").await,
            h,
            system: ScriptedSystem::default(),
        }
    }

    async fn run(&self, document: PivotV3, case: &str) -> Outcome {
        let sides = (self.front.addr(), self.back.addr());
        run(document, (&self.alice, &self.bob), sides, &self.system, case).await
    }

    /// The caller's CANCEL of `invite`, the INVITE ended by it, and no call
    /// left in the system.
    async fn cancelled(&self, mut invite: ServerTxn) {
        self.front.receive("CANCEL").await.respond(200, "OK").await;
        invite.respond(487, "Request Terminated").await;
        invite.expect_ack().await;
        self.system.done.store(true, Ordering::SeqCst);
    }
}

/// The one failure of `outcome`, the step that waited in vain.
fn waited_in_vain(outcome: &Outcome) -> &str {
    match outcome.verdict.failures.as_slice() {
        [Failure::ExpectTimedOut { step, .. }] => step,
        other => panic!("{other:#?}"),
    }
}

fn step(id: &str, leg: &str, op: &str, after: &str, msg: Value) -> Value {
    let mut step = json!({ "id": id, "leg": leg, "op": op, "delay": delay(after, 0), "msg": msg });
    if op == "expect" {
        step["check"] = json!("record");
    }
    step
}

/// Leg `A`'s INVITE, sent first, to the system at `front`.
fn dials(front: SocketAddr) -> Value {
    let invite = json!({
        "method": "INVITE",
        "body": { "ref": "resources/uac1_offer.sdp", "rewrite": ["c=addr", "m=port"] },
        "ruri": { "frozen": format!("sip:callee@{front}") },
        "from": { "form": "private", "pos": "caller" },
        "to": { "frozen": "sip:callee@pivot.invalid" }
    });
    step("a1", "A", "send", "trigger", invite)
}

/// The response `status` to an INVITE.
fn answer(status: u16) -> Value {
    json!({ "cseq-method": "INVITE", "status": status })
}

/// A call from leg `A` to leg `B` of which nothing but the 100 comes in time.
fn unanswered(front: SocketAddr) -> PivotV3 {
    let flow = vec![
        dials(front),
        step("a2", "A", "expect", "step:a1", answer(100)),
        step("a3", "A", "expect", "step:a2", answer(200)),
        step("b1", "B", "expect", "step:a3", json!({ "method": "INVITE" })),
    ];
    document_of(flow, json!([]), BUDGET_MS)
}

/// A system slower than the script dials the called party once the script is
/// given up. That leg refuses the INVITE (RFC 3261 §21.4.18), so the system
/// does not repeat it, and the failure the run had stays its only one.
#[tokio::test(start_paused = true)]
async fn an_invite_that_reaches_the_called_party_after_the_script_is_refused() {
    let scene = Scene::new("late").await;
    let system = async {
        let mut caller = scene.front.receive("INVITE").await;
        caller.respond(100, "Trying").await;
        tokio::time::sleep(Duration::from_millis(BUDGET_MS + 100)).await;
        let mut called = scene.back.invite(&scene.bob).with_sdp(SYSTEM_SDP).send().await;
        called.expect(480).await;
        scene.cancelled(caller).await;
    };
    let document = unanswered(scene.front.addr());
    let (outcome, ()) = tokio::join!(scene.run(document, "given-up-late"), system);
    assert_eq!(waited_in_vain(&outcome), "a3");
    scene.h.finish().await;
}

/// An INVITE past the one leg that can claim one stands in the recording as no
/// leg's, unanswered till its sender gives up (RFC 3261 §17.1.1.2, Timer B), and
/// the failure the run had stays its only one.
#[tokio::test(start_paused = true)]
async fn a_late_invite_no_leg_can_claim_is_recorded_as_no_leg_s() {
    let scene = Scene::new("unclaimed").await;
    let system = async {
        let mut caller = scene.front.receive("INVITE").await;
        caller.respond(100, "Trying").await;
        tokio::time::sleep(Duration::from_millis(BUDGET_MS + 100)).await;
        let mut claimed = scene.back.invite(&scene.bob).with_sdp(SYSTEM_SDP).send().await;
        let _unclaimed = scene.back.invite(&scene.bob).with_sdp(SYSTEM_SDP).send().await;
        claimed.expect(480).await;
        scene.cancelled(caller).await;
    };
    let document = unanswered(scene.front.addr());
    let (outcome, ()) = tokio::join!(scene.run(document, "given-up-unclaimed"), system);
    assert_eq!(waited_in_vain(&outcome), "a3");
    let legs = outcome.recording.legs();
    let [invite] = legs["unattributed"].as_slice() else { panic!("{legs:#?}") };
    assert!(invite.wire().starts_with(b"INVITE "));
    tokio::time::sleep(Duration::from_millis(64 * 500)).await;
    scene.h.finish().await;
}

/// A call from leg `A`, challenged and placed again with credentials, that leg
/// `B` rings for and never answers. The stack composes one INVITE a call, so the
/// second is stated whole.
fn challenged(front: SocketAddr) -> PivotV3 {
    let mut ack = step("a3", "A", "send", "step:a2", json!({ "cseq": 1, "method": "ACK" }));
    ack["auto"] = json!(true);
    let flow = vec![
        dials(front),
        step("a2", "A", "expect", "step:a1", answer(401)),
        ack,
        step("a4", "A", "send", "step:a3", json!({ "method": "INVITE" })),
        step("b1", "B", "expect", "step:a4", json!({ "method": "INVITE" })),
        step("b2", "B", "send", "step:b1", answer(180)),
        step("a5", "A", "expect", "step:b2", answer(180)),
        step("a6", "A", "expect", "step:a5", answer(200)),
    ];
    let mut document = document_of(flow, json!([]), BUDGET_MS);
    let again = json!([{ "id": "d1", "kind": "raw-message", "step": "a4",
                         "ref": "resources/uac1_invite_with_credentials.sip" }]);
    document.deviations = serde_json::from_value(again).expect("a deviation");
    document
}

/// A caller whose INVITE was challenged has the one it sent again still
/// pending: it cancels that one (RFC 3261 §9.1), and the call ends on both legs.
#[tokio::test(start_paused = true)]
async fn a_challenged_caller_cancels_the_invite_it_sent_again() {
    let scene = Scene::new("challenged").await;
    let system = async {
        let mut first = scene.front.receive("INVITE").await;
        first
            .respond(401, "Unauthorized")
            .with_header("WWW-Authenticate", "Digest realm=\"sip\", nonce=\"n1\"")
            .await;
        first.expect_ack().await;
        let mut again = scene.front.receive("INVITE").await;
        let mut called = scene.back.invite(&scene.bob).with_sdp(SYSTEM_SDP).send().await;
        called.expect(180).await;
        again.respond(180, "Ringing").await;
        called.expect(480).await;
        scene.cancelled(again).await;
    };
    let document = challenged(scene.front.addr());
    let (outcome, ()) = tokio::join!(scene.run(document, "given-up-challenged"), system);
    assert_eq!(waited_in_vain(&outcome), "a6");
    scene.h.finish().await;
}
