//! **A node lost while the realign of a release reroute waits for the final to
//! an UPDATE offer** (RFC 3264 §4, RFC 3311 §5.2): the call's maximum duration
//! rerouted A, B's peer, to C, whose 2xx makes the offer the re-INVITE to A
//! carries. An UPDATE offer relayed between A and B, whichever of them made it,
//! has no final yet, so that re-INVITE has not left. The replication is
//! healthy, so R1 of `docs/guide/ha.md` binds: the survivor holds the
//! re-INVITE on, takes the final and sends the re-INVITE in that turn.
//!
//! - **lost**: once the replication holds C's 2xx, nothing else pending;
//! - **the final**: arrives at the survivor;
//! - **heal**: none before the call ends.
//!
//! Beyond the failover sweep: two exchanges of the stack's own on one call.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallReleaseResponse, NewCallResponse, ReleaseOutcome,
    ScriptedDecisionEngine,
};
use call::ReleaseEventKind;
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut};
use scenario_harness::callflow::hangup;
use scenario_harness::{Agent, Dialog, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::ack_sent_again_within_64t1::{
    drain_tu_past_acks_sent_again, receive_past_acks_sent_again,
};
use crate::departure_support::{bring_up_deciding, call_id_placed_on, kill_announced};
use crate::inflight_resend::{reboot_and_reclaim, settle_to_one_cdr};
use crate::sdp::apart_from_origin;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// A's and B's descriptions in the UPDATE exchange.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
const CAROL_OFFER: &str = "v=0\r\no=carol 7 7 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// A's answer to [`CAROL_OFFER`].
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const CAROL: &str = "127.0.0.1:5071";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(5);
/// Past every round trip of one step.
const SETTLED: Duration = Duration::from_millis(200);
/// How long before [`CAP`] at least the UPDATE leaves.
const LEAD: Duration = Duration::from_millis(400);
/// The hops of a final to the survivor and of what it sends on to A, in ms.
const HOPS_MS: u64 = 10;

/// Who offers in the UPDATE left without a final.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Offerer {
    Caller,
    Callee,
}

/// The call `b2` took over from `b1`, the re-INVITE to A waiting for the final
/// to the UPDATE offer.
struct Held {
    fh: FailoverHarness,
    proxy: ProxySut,
    b1: ReplicatedB2buaSut,
    b2: ReplicatedB2buaSut,
    call_ref: String,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    _bob_dialog: Dialog,
    /// The UPDATE at its sender.
    asked: InDialogTxn,
    /// The UPDATE at the party it was relayed to.
    held: ServerTxn,
}

/// B at first, C once the maximum duration is reached.
fn decision() -> Arc<dyn CallDecisionEngine> {
    let engine = ScriptedDecisionEngine::builder()
        .fallback(|_req| {
            let mut route = route_to("127.0.0.1", 5070);
            route.features.platform.max_duration_ms = CAP.as_millis() as i64;
            route.callback_context = Some("ctx-release".into());
            route.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(route)
        })
        .on_release(|_req| {
            ReleaseOutcome::Respond(CallReleaseResponse::Route(route_to("127.0.0.1", 5071)))
        });
    Arc::new(engine.build())
}

impl Held {
    async fn taken_over(name: &str, offerer: Offerer) -> Held {
        let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let carol = fh.agent("carol", CAROL).await;
        let (proxy, b1, b2) = bring_up_deciding(&mut fh, decision()).await;

        let invite = alice.invite(&bob).with_sdp(ALICE_OFFER);
        let placed = invite.identity(call_id_placed_on("b1", name), "alice-tag");
        let mut call = placed.through(proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
        call.expect(200).await;
        let mut alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let mut bob_dialog = uas.dialog();
        fh.advance(SETTLED).await;
        let call_ref = b2.scan_one_backed_up("b1").await.expect("the call replicated");

        fh.advance(CAP - SETTLED - LEAD).await;
        let (asked, held) = match offerer {
            Offerer::Caller => {
                let asked = alice_dialog.request(InDialogMethod::Update, Some(ALICE_SECOND)).await;
                (asked, bob.receive("UPDATE").await)
            }
            Offerer::Callee => {
                let asked = bob_dialog.request(InDialogMethod::Update, Some(BOB_SECOND)).await;
                (asked, alice.receive("UPDATE").await)
            }
        };
        let mut dialled = carol.receive("INVITE").await;
        dialled.respond(200, "OK").with_sdp(CAROL_OFFER).await;
        let mut t = Held {
            fh,
            proxy,
            b1,
            b2,
            call_ref,
            alice,
            bob,
            carol,
            alice_dialog,
            _bob_dialog: bob_dialog,
            asked,
            held,
        };
        t.realign_waits().await;
        kill_announced(&mut t.fh, &mut t.b1, &t.b2, "b1", &t.proxy).await;
        assert!(t.b2.serves(&t.call_ref), "the survivor serves the call");
        t.realign_waits().await;
        t
    }

    /// No INVITE left toward A.
    async fn realign_waits(&self) {
        self.fh.advance(SETTLED).await;
        let left = self.invites_to_alice();
        assert!(left.is_empty(), "the re-INVITE to A waits for the final to the UPDATE: {left:?}");
    }

    /// When each INVITE reaching A left, a copy included.
    fn invites_to_alice(&self) -> Vec<u64> {
        let entries = self.fh.sip_entries();
        let at_alice = entries.iter().filter(|e| e.to == self.alice.addr());
        at_alice.filter(|e| e.raw.starts_with(b"INVITE ")).map(|e| e.sent_ms).collect()
    }

    /// `from`'s final to the UPDATE has reached the survivor: the re-INVITE left
    /// in that turn, A answers it, the ACK of C's 2xx carries her answer, B is
    /// released, and A and C talk until she hangs up. The call leaves one CDR.
    async fn completes(mut self, from: &Agent) {
        self.fh.advance(SETTLED).await;
        let entries = self.fh.sip_entries();
        let finals = entries.iter().filter(|e| e.from == from.addr());
        let answered = finals.filter(|e| e.raw.starts_with(b"SIP/2.0 200 ")).next_back();
        let answered = answered.expect("the final to the UPDATE").sent_ms;
        let left = self.invites_to_alice();
        assert_eq!(left.len(), 1, "one re-INVITE left toward A: {left:?}");
        let waited = left[0] - answered;
        assert!(waited <= HOPS_MS, "in the turn that took the final: {waited} ms after it");

        let mut realign = self.alice.receive("INVITE").await;
        let offer = String::from_utf8_lossy(realign.request().body()).into_owned();
        assert_eq!(apart_from_origin(&offer), apart_from_origin(CAROL_OFFER), "C's offer");
        realign.respond(200, "OK").with_sdp(ALICE_THIRD).await;
        receive_past_acks_sent_again(&self.fh, &self.alice, "ACK").await;
        let ack = self.carol.receive("ACK").await;
        let answer = String::from_utf8_lossy(ack.request().body()).into_owned();
        assert_eq!(apart_from_origin(&answer), apart_from_origin(ALICE_THIRD), "A's answer");
        self.bob.receive("BYE").await.respond(200, "OK").await;
        hangup(&mut self.alice_dialog, &self.carol).await;

        let parties = [&self.alice, &self.bob, &self.carol];
        for party in parties {
            let heard = drain_tu_past_acks_sent_again(&self.fh, party).await;
            assert_eq!(heard, 0, "{} hears nothing more", party.name());
        }
        reboot_and_reclaim(&mut self.fh, &mut self.b1, &self.b2, "b1", &self.proxy).await;
        let nodes = [&self.b1, &self.b2];
        settle_to_one_cdr(&self.fh, &parties, &nodes, &self.call_ref).await;
        self.fh.tear_down().await;
    }
}

/// B's answer to A's UPDATE offer reaches the survivor.
#[tokio::test(start_paused = true)]
async fn the_survivor_sends_the_realign_as_it_takes_the_answer_to_the_callers_update() {
    let mut t = Held::taken_over("reroute-held-update-hers", Offerer::Caller).await;
    t.held.respond(200, "OK").with_sdp(BOB_SECOND).await;
    t.asked.expect(200).await;
    let bob = t.bob.clone();
    t.completes(&bob).await;
}

/// A's answer to B's UPDATE offer reaches the survivor.
#[tokio::test(start_paused = true)]
async fn the_survivor_sends_the_realign_as_it_takes_the_answer_to_the_callees_update() {
    let mut t = Held::taken_over("reroute-held-update-his", Offerer::Callee).await;
    t.held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    t.asked.expect(200).await;
    let alice = t.alice.clone();
    t.completes(&alice).await;
}
