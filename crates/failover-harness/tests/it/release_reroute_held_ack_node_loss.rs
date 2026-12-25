//! **A node lost while the ACK of a release reroute's replacement waits**: the
//! call's maximum duration rerouted A, B's peer, to C, whose 2xx makes the offer
//! the re-INVITE to A carries, unanswered when the node is lost (RFC 3725 §4.1,
//! flow I). The replication is healthy, so R1 of `docs/guide/ha.md` binds: the
//! survivor holds C's ACK on, no copy of its 2xx drawing one. A's answer leaves
//! in it, on the one re-INVITE she was sent. Where she never answers, the ACK
//! rejecting C's streams leaves 60·T1 after C's 2xx, not after the takeover,
//! inside C's 64·T1 give-up (RFC 3261 §13.3.1.4).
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
use scenario_harness::{Agent, Dialog, ServerTxn};

use crate::ack_sent_again_within_64t1::{
    drain_tu_past_acks_sent_again, receive_past_acks_sent_again,
};
use crate::departure_support::{bring_up_deciding, call_id_placed_on, kill_announced};
use crate::inflight_resend::{reboot_and_reclaim, round_invites_sent_to, settle_to_one_cdr};
use crate::sdp::{apart_from_origin, rejects_every_stream};

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
const CAROL_OFFER: &str = "v=0\r\no=carol 7 7 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// A's answer to [`CAROL_OFFER`].
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const CAROL: &str = "127.0.0.1:5071";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(5);
/// Past every round trip of one step.
const SETTLED: Duration = Duration::from_millis(200);
/// The longest C's ACK waits for A's answer: 60·T1 past C's 2xx.
const HOLD_BOUND: Duration = Duration::from_secs(30);

/// The call `b2` took over from `b1`, C's ACK held for the answer A owes to
/// `realign`.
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
    /// The INVITE that dialled C, answered.
    dialled: ServerTxn,
    /// The re-INVITE carrying C's offer, at A.
    realign: ServerTxn,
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
    /// The reroute offers C's session to A, who sends a provisional alone; the
    /// node is lost `into` the hold and C repeats its 2xx to the survivor.
    async fn taken_over(name: &str, into: Duration) -> Held {
        let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let carol = fh.agent("carol", CAROL).await;
        let (proxy, mut b1, b2) = bring_up_deciding(&mut fh, decision()).await;

        let invite = alice.invite(&bob).with_sdp(ALICE_OFFER);
        let placed = invite.identity(call_id_placed_on("b1", name), "alice-tag");
        let mut call = placed.through(proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
        call.expect(200).await;
        let alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        fh.advance(SETTLED).await;
        let call_ref = b2.scan_one_backed_up("b1").await.expect("the call replicated");

        fh.advance(CAP).await;
        let mut dialled = carol.receive("INVITE").await;
        dialled.respond(200, "OK").with_sdp(CAROL_OFFER).await;
        let mut realign = alice.receive("INVITE").await;
        let offer = String::from_utf8_lossy(realign.request().body()).into_owned();
        assert_eq!(apart_from_origin(&offer), apart_from_origin(CAROL_OFFER), "C's offer");
        realign.respond(100, "Trying").await;

        fh.advance(into).await;
        kill_announced(&mut fh, &mut b1, &b2, "b1", &proxy).await;
        assert!(b2.serves(&call_ref), "the survivor serves the call");
        dialled.respond(200, "OK").with_sdp(CAROL_OFFER).await;
        fh.advance(SETTLED).await;
        let t =
            Held { fh, proxy, b1, b2, call_ref, alice, bob, carol, alice_dialog, dialled, realign };
        assert_eq!(t.sent_to_carol_ms("ACK "), Vec::<u64>::new(), "C's ACK waits for A's answer");
        t
    }

    /// When each datagram reaching C left whose start line begins `start`.
    fn sent_to_carol_ms(&self, start: &str) -> Vec<u64> {
        let entries = self.fh.sip_entries();
        let at_carol = entries.iter().filter(|e| e.to == self.carol.addr());
        at_carol.filter(|e| e.raw.starts_with(start.as_bytes())).map(|e| e.sent_ms).collect()
    }

    /// When C's first 2xx left.
    fn answered_ms(&self) -> u64 {
        let entries = self.fh.sip_entries();
        let mut from_carol = entries.iter().filter(|e| e.from == self.carol.addr());
        from_carol.find(|e| e.raw.starts_with(b"SIP/2.0 200")).expect("C's 2xx").sent_ms
    }

    /// A was sent her one re-INVITE and no party hears more; the call leaves one
    /// CDR.
    async fn settles(mut self) {
        let parties = [&self.alice, &self.bob, &self.carol];
        for party in parties {
            let heard = drain_tu_past_acks_sent_again(&self.fh, party).await;
            assert_eq!(heard, 0, "{} hears nothing more", party.name());
        }
        let offer = String::from_utf8_lossy(self.realign.request().body()).into_owned();
        let invites = round_invites_sent_to(&self.fh, self.alice.addr(), &offer);
        assert_eq!(invites, 1, "one re-INVITE carries C's offer to A");
        reboot_and_reclaim(&mut self.fh, &mut self.b1, &self.b2, "b1", &self.proxy).await;
        let nodes = [&self.b1, &self.b2];
        settle_to_one_cdr(&self.fh, &parties, &nodes, &self.call_ref).await;
        self.fh.tear_down().await;
    }
}

/// A answers: C's one ACK carries her answer, B is released and A and C talk
/// until she hangs up. A later copy of C's 2xx draws that ACK again.
#[tokio::test(start_paused = true)]
async fn the_survivor_carries_her_answer_in_the_held_ack() {
    let mut t = Held::taken_over("reroute-held-ack-answered", SETTLED).await;
    t.realign.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    t.alice.receive_absorbing("ACK", &["INVITE"]).await;
    let ack = t.carol.receive("ACK").await;
    let answer = String::from_utf8_lossy(ack.request().body()).into_owned();
    assert_eq!(apart_from_origin(&answer), apart_from_origin(ALICE_SECOND), "A's answer");
    t.bob.receive("BYE").await.respond(200, "OK").await;

    t.dialled.respond(200, "OK").with_sdp(CAROL_OFFER).await;
    let again = t.carol.receive("ACK").await;
    assert_eq!(again.request().body(), ack.request().body(), "the ACK its 2xx drew (§13.2.2.4)");
    t.fh.advance(HOLD_BOUND * 2).await;
    hangup(&mut t.alice_dialog, &t.carol).await;
    t.settles().await;
}

/// A never answers, the node lost ten seconds into the hold: C hears its
/// offer rejected at the bound its 2xx set, then the call ends on every party.
#[tokio::test(start_paused = true)]
async fn the_survivor_ends_the_hold_at_the_bound_the_2xx_set() {
    let t = Held::taken_over("reroute-held-ack-unanswered", Duration::from_secs(10)).await;
    t.fh.advance(HOLD_BOUND).await;
    let ack = t.carol.receive("ACK").await;
    let answer = String::from_utf8_lossy(ack.request().body()).into_owned();
    assert!(rejects_every_stream(&answer), "C's offer is answered, rejected: {answer:?}");
    let held = Duration::from_millis(t.sent_to_carol_ms("ACK ")[0] - t.answered_ms());
    assert!(
        (HOLD_BOUND - SETTLED..HOLD_BOUND + SETTLED).contains(&held),
        "the bound runs from C's 2xx, not from the takeover: {held:?}"
    );
    receive_past_acks_sent_again(&t.fh, &t.carol, "BYE").await.respond(200, "OK").await;
    t.alice.receive_absorbing("BYE", &["INVITE", "CANCEL"]).await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    t.settles().await;
}
