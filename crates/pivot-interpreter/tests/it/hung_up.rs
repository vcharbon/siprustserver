//! A run told to hang up, against a scripted back-to-back system: `front`
//! where the caller's leg `A` dials, `back` where the called leg `B` is
//! dialled from. Every leg ends the call it holds as RFC 3261 has it, and the
//! run names each one it could not end ([`Outcome::hung_up`]).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use pivot_interpreter::{
    Booking, ClockMode, HangUp, IdentityBindings, Lane, Outcome, RunConfig, Window,
};
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Dialog, Harness, ServerTxn, OFFER_SDP};

use crate::foreign_dialog::{Composer, ScriptedSystem};

/// A call from `A` to `B` set up at once, then a re-INVITE from `A` that `B`
/// refuses 488, then `A`'s BYE a minute later.
fn document(front: SocketAddr) -> PivotV3 {
    let delay = |from: &str, ms: u64| serde_json::json!({ "compressible": false, "from": from, "ms": ms, "timer_linked": false });
    let body = |file: &str| serde_json::json!({ "ref": format!("resources/{file}"), "rewrite": ["c=addr", "m=port"] });
    let refused = serde_json::json!({ "cseq-method": "INVITE", "reason": "Not Acceptable Here", "status": 488 });
    let ok =
        |method: &str| serde_json::json!({ "cseq-method": method, "reason": "OK", "status": 200 });
    let doc = serde_json::json!({
        "pivot_version": 3,
        "actors": [
            { "endpoint": "ep-caller", "id": "uac1", "identity": "caller", "kind": "uac" },
            { "claim": { "by": "arrival-order" }, "endpoint": "ep-callee", "id": "uas1", "kind": "uas" }
        ],
        "calls": [{ "attempts": [{ "branch": 0, "callee": { "identity": "called" }, "leg": "B", "position": 0 }],
                    "caller_leg": "A", "id": "c1" }],
        "case": { "family": "transparent", "id": "hung-up", "lanes": { "upstream-demo": "ok" },
                  "origin": "authored", "title": "hung-up", "variant": "repro" },
        "endpoints": [
            { "binding": "dedicated", "id": "ep-caller", "observed": "127.0.0.1:5060", "side": "peer" },
            { "binding": "dedicated", "id": "ep-callee", "observed": "127.0.0.1:5070", "side": "peer" }
        ],
        "identities": [
            { "forms": ["private"], "kind": "external-caller", "name": "caller" },
            { "forms": [], "kind": "unknown", "name": "called" }
        ],
        "legs": [{ "actor": "uac1", "dir": "out", "id": "A" }, { "actor": "uas1", "dir": "in", "id": "B" }],
        "timing": { "expect_budget_ms": 90000, "settle_budget_ms": 60000 },
        "flow": [
            { "id": "a1", "leg": "A", "op": "send", "delay": delay("trigger", 0),
              "msg": { "method": "INVITE", "body": body("uac1_offer.sdp"),
                       "ruri": { "frozen": format!("sip:callee@{front}") },
                       "from": { "form": "private", "pos": "caller" },
                       "to": { "frozen": "sip:callee@pivot.invalid" } } },
            { "id": "b1", "leg": "B", "op": "expect", "check": "record", "delay": delay("step:a1", 0),
              "msg": { "method": "INVITE" } },
            { "id": "b2", "leg": "B", "op": "send", "delay": delay("step:b1", 0),
              "msg": { "body": body("uas1_answer.sdp"), "cseq-method": "INVITE", "reason": "OK", "status": 200 } },
            { "id": "b3", "leg": "B", "op": "expect", "check": "record", "auto": true,
              "confirms_dialog": true, "in_dialog": true, "delay": delay("step:b2", 0),
              "msg": { "cseq": 1, "method": "ACK" } },
            { "id": "a2", "leg": "A", "op": "expect", "check": "record", "delay": delay("step:b2", 0),
              "msg": ok("INVITE") },
            { "id": "a3", "leg": "A", "op": "send", "auto": true, "confirms_dialog": true,
              "in_dialog": true, "delay": delay("step:a2", 0), "msg": { "cseq": 1, "method": "ACK" } },
            { "id": "a4", "leg": "A", "op": "send", "in_dialog": true, "delay": delay("step:a3", 1000),
              "msg": { "method": "INVITE", "body": body("uac1_reoffer.sdp") } },
            { "id": "b4", "leg": "B", "op": "expect", "check": "record", "in_dialog": true,
              "delay": delay("step:a4", 0), "msg": { "method": "INVITE" } },
            { "id": "b5", "leg": "B", "op": "send", "in_dialog": true, "delay": delay("step:b4", 0),
              "msg": refused.clone() },
            { "id": "a5", "leg": "A", "op": "expect", "check": "record", "in_dialog": true,
              "delay": delay("step:b5", 0), "msg": refused },
            { "id": "a6", "leg": "A", "op": "send", "auto": true, "in_dialog": true,
              "delay": delay("step:a5", 0), "msg": { "cseq": 2, "method": "ACK" } },
            { "id": "a7", "leg": "A", "op": "send", "in_dialog": true, "delay": delay("step:a6", 60000),
              "msg": { "method": "BYE" } },
            { "id": "a8", "leg": "A", "op": "expect", "check": "record", "in_dialog": true,
              "delay": delay("step:a7", 0), "msg": ok("BYE") }
        ]
    });
    PivotV3::from_json(&doc.to_string()).expect("the document parses")
}

/// The parties of one test on addresses of their own, the order given to the
/// run, and the system's own half of "no active call".
struct Scene {
    h: Harness,
    alice: Agent,
    bob: Agent,
    front: Agent,
    back: Agent,
    hangup: HangUp,
    system: ScriptedSystem,
}

impl Scene {
    async fn new(name: &str, port: u16) -> Scene {
        let h = Harness::new(format!("pivot-hung-up-{name}"));
        let at = |offset: u16| format!("127.0.0.1:{}", port + offset);
        Scene {
            alice: h.agent("alice", &at(0)).await,
            bob: h.agent("bob", &at(1)).await,
            front: h.agent("front", &at(2)).await,
            back: h.agent("back", &at(3)).await,
            h,
            hangup: HangUp::default(),
            system: ScriptedSystem::default(),
        }
    }

    /// The run of [`document`], `case` its bundle's name.
    async fn run(&self, case: &str) -> Outcome {
        let front = self.front.addr();
        let config = RunConfig::new("upstream-demo", ClockMode::Virtual, front.to_string())
            .with_identities(IdentityBindings::new().bind("caller", "private", "0009001"));
        let lane = Lane {
            agents: BTreeMap::from([
                ("uac1".to_string(), self.alice.clone()),
                ("uas1".to_string(), self.bob.clone()),
            ]),
            route_target: front,
            leg_route_targets: BTreeMap::from([("B".to_string(), self.back.addr())]),
            media: Booking::new("127.0.0.1", 40000),
            base_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"),
            composer: &Composer,
            events: None,
            injector: None,
            tap: None,
            window: Window::NONE,
            hangup: self.hangup.clone(),
            reader: std::sync::Arc::new(sip_message::CustomParser::built()),
        };
        let dir = std::env::temp_dir().join("pivot-runs").join(case);
        pivot_interpreter::replay(document(front), config, lane, &self.system, &dir)
            .await
            .expect("the run replays and leaves its bundle")
    }

    /// The call set up on both sides: the dialog `back` holds with `bob`.
    async fn talking(&self) -> Dialog {
        let mut caller = self.front.receive("INVITE").await;
        let mut callee = self.back.invite(&self.bob).with_sdp(OFFER_SDP).send().await;
        callee.expect(200).await;
        let dialog = callee.ack().await;
        caller.respond(200, "OK").with_sdp(OFFER_SDP).await;
        self.front.receive("ACK").await;
        dialog
    }

    /// The system holds no call from now on.
    fn holds_nothing(&self) {
        self.system.done.store(true, Ordering::SeqCst);
    }

    /// The next BYE of each leg, `A`'s then `B`'s.
    async fn byes(&self) -> [ServerTxn; 2] {
        [self.front.receive("BYE").await, self.back.receive("BYE").await]
    }

    /// The BYE each leg sends, answered.
    async fn answers_both_byes(&self) {
        for mut bye in self.byes().await {
            bye.respond(200, "OK").await;
        }
    }
}

/// A leg whose BYE no final answers is one the run could not end.
#[tokio::test(start_paused = true)]
async fn a_bye_the_system_never_answers_is_named_as_left_open() {
    let scene = Scene::new("mute", 5210).await;
    let system = async {
        scene.talking().await;
        scene.holds_nothing();
        scene.hangup.raise();
        scene.byes().await;
    };
    let (outcome, _) = tokio::join!(scene.run("hung-up-mute"), system);
    let named = |leg: &str| format!("leg {leg} sent a BYE no final has answered yet");
    assert_eq!(outcome.hung_up, Some(vec![named("A"), named("B")]));
    let _ = scene.h.finish().await;
}

/// A refused re-INVITE leaves the dialog as it was (RFC 3261 §14.1): both
/// legs still hold it, and each ends it with a BYE.
#[tokio::test(start_paused = true)]
async fn a_call_whose_last_re_invite_was_refused_ends_on_a_bye_from_each_leg() {
    let scene = Scene::new("refused", 5220).await;
    let system = async {
        let mut callee = scene.talking().await;
        let mut offered = scene.front.receive("INVITE").await;
        callee.reinvite(Some(OFFER_SDP)).await.expect(488).await;
        offered.respond(488, "Not Acceptable Here").await;
        offered.expect_ack().await;
        scene.holds_nothing();
        scene.hangup.raise();
        scene.answers_both_byes().await;
    };
    let (outcome, ()) = tokio::join!(scene.run("hung-up-refused"), system);
    assert_eq!(outcome.hung_up, Some(Vec::new()));
    let _ = scene.h.finish().await;
}

/// The final of a re-INVITE pending when the BYE goes out is acknowledged as
/// it arrives (RFC 3261 §17.1.1.3), the BYE's own final still to come.
#[tokio::test(start_paused = true)]
async fn a_re_invite_s_final_is_acknowledged_before_the_bye_s_own_final_comes() {
    let scene = Scene::new("pending", 5230).await;
    let system = async {
        scene.talking().await;
        let mut pending = scene.front.receive("INVITE").await;
        scene.holds_nothing();
        scene.hangup.raise();
        let [mut caller, mut called] = scene.byes().await;
        called.respond(200, "OK").await;
        pending.respond(487, "Request Terminated").await;
        pending.expect_ack().await;
        caller.respond(200, "OK").await;
    };
    let (outcome, ()) = tokio::join!(scene.run("hung-up-pending"), system);
    assert_eq!(outcome.hung_up, Some(Vec::new()));
    let _ = scene.h.finish().await;
}

/// The system dials the called party while the caller's CANCEL crosses it: no
/// provisional of the called leg lets the system cancel that INVITE (RFC 3261
/// §9.1), so the leg ends it itself.
#[tokio::test(start_paused = true)]
async fn an_invite_that_reaches_the_called_party_after_the_order_is_refused() {
    let scene = Scene::new("late", 5240).await;
    let system = async {
        let mut caller = scene.front.receive("INVITE").await;
        caller.respond(100, "Trying").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        scene.hangup.raise();
        scene.front.receive("CANCEL").await.respond(200, "OK").await;
        let mut called = scene.back.invite(&scene.bob).with_sdp(OFFER_SDP).send().await;
        called.expect(480).await;
        caller.respond(487, "Request Terminated").await;
        caller.expect_ack().await;
        scene.holds_nothing();
    };
    let (outcome, ()) = tokio::join!(scene.run("hung-up-late"), system);
    assert_eq!(outcome.hung_up, Some(Vec::new()));
    let _ = scene.h.finish().await;
}

/// An INVITE past the one leg that can claim one is neither answered nor
/// passed over: the run names it as left open.
#[tokio::test(start_paused = true)]
async fn a_late_invite_no_leg_can_claim_is_named_as_left_open() {
    let scene = Scene::new("unclaimed", 5250).await;
    let system = async {
        let mut caller = scene.front.receive("INVITE").await;
        caller.respond(100, "Trying").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        scene.hangup.raise();
        scene.front.receive("CANCEL").await.respond(200, "OK").await;
        let mut claimed = scene.back.invite(&scene.bob).with_sdp(OFFER_SDP).send().await;
        let _unclaimed = scene.back.invite(&scene.bob).with_sdp(OFFER_SDP).send().await;
        claimed.expect(480).await;
        caller.respond(487, "Request Terminated").await;
        caller.expect_ack().await;
        scene.holds_nothing();
    };
    let (outcome, ()) = tokio::join!(scene.run("hung-up-unclaimed"), system);
    let named = "leg unattributed owes a 480 to the INVITE it took";
    assert_eq!(outcome.hung_up, Some(vec![named.to_string()]));
    let _ = scene.h.finish().await;
}
