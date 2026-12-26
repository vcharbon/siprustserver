//! **The worker that dialled a hop is lost before the hop says anything.** The
//! worker that serves the call next sends the INVITE again: a live hop answers
//! that copy with its latest provisional (RFC 3261 §17.2.1), and one that stays
//! silent is reported dead at the first-response deadline (ADR-0044), counted
//! from that copy, so the call goes on to its next route.
//!
//! Beyond the failover sweep: a hop that answers nothing.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth};
use scenario_harness::agent::{Agent, ClientInvite, Dialog};
use scenario_harness::ServerTxn;

use crate::dead_hop_leg_taken_over::ANSWER;
use crate::departure_support::{bring_up_deciding, kill_announced, placed};
use crate::inflight_resend::{settle_to_one_cdr, split_mut, survivor_of, REPLICATE};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// The default first-response deadline, and a margin past it.
const DEAD_HOP: Duration = Duration::from_millis(5_300);

/// Routes to bob; a hop reported dead fails over to carol.
fn failing_over() -> Arc<dyn CallDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_| {
                let mut r = route_to("127.0.0.1", 5070);
                r.callback_context = Some("silent-hop-ctx".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|req| {
                assert_eq!(req.failure.timeout_kind.as_deref(), Some("response"));
                CallTreatment::Route(route_to("127.0.0.1", 5071))
            })
            .build(),
    )
}

/// A call whose INVITE to bob left its primary, bob silent so far.
struct Dialled {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    proxy: ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    call: ClientInvite,
    at_bob: ServerTxn,
    pri_ord: String,
    call_ref: String,
}

impl Dialled {
    async fn start(name: &str) -> Self {
        let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
        let alice = fh.agent("alice", "127.0.0.1:5060").await;
        let bob = fh.agent("bob", "127.0.0.1:5070").await;
        let carol = fh.agent("carol", "127.0.0.1:5071").await;
        let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, failing_over()).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
        call.expect(100).await;
        let at_bob = bob.receive("INVITE").await;
        let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
        Self { fh, alice, bob, carol, proxy, w_b1, w_b2, call, at_bob, pri_ord, call_ref }
    }

    /// The primary dies for good and its peer takes the call over.
    async fn taken_over(&mut self) {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        kill_announced(&mut self.fh, primary, survivor, &self.pri_ord, &self.proxy).await;
    }

    /// The primary restarts empty before the proxy reads it dead, and takes
    /// the call back.
    async fn restarted_in_place(&mut self) {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        self.fh.mark(&self.pri_ord, None, "restart", "the serving node restarts empty");
        primary.crash();
        let address = primary.reboot().await;
        self.proxy.set_address(&self.pri_ord, address);
        self.fh.note_worker_rebound(&self.pri_ord, address);
        survivor.simulate_peer_added(&self.pri_ord);
        while !primary.is_ready() {
            self.fh.advance(Duration::from_millis(100)).await;
        }
        self.proxy.set_health(&self.pri_ord, WorkerHealth::Alive);
    }

    /// Bob's silence sends the call to carol, who answers it.
    async fn goes_on_to_carol(mut self, name: &str) {
        let copies = self.bob.drain().await;
        assert!(copies >= 1, "the INVITE leaves again for a hop that said nothing");
        self.fh.advance(DEAD_HOP).await;
        let mut uas = self.carol.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        self.call.expect(200).await;
        let dialog = self.call.ack().await;
        self.carol.receive("ACK").await;
        self.hung_up(dialog, name, true).await;
    }

    async fn hung_up(self, mut dialog: Dialog, name: &str, by_carol: bool) {
        let callee = if by_carol { &self.carol } else { &self.bob };
        self.fh.advance(REPLICATE).await;
        scenario_harness::callflow::hangup(&mut dialog, callee).await;
        self.fh.advance(Duration::from_secs(70)).await;
        let peers = [&self.alice, &self.bob, &self.carol];
        settle_to_one_cdr(&self.fh, &peers, &[&self.w_b1, &self.w_b2], &self.call_ref).await;
        self.fh.assert_sip_rfc_clean(name);
        self.fh.tear_down().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_hop_is_left_for_the_next_route_by_the_survivor() {
    let name = "silent-hop-taken-over";
    let mut call = Dialled::start(name).await;
    call.taken_over().await;
    call.goes_on_to_carol(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_hop_is_left_for_the_next_route_by_a_primary_restarted_in_place() {
    let name = "silent-hop-restarted";
    let mut call = Dialled::start(name).await;
    call.restarted_in_place().await;
    call.goes_on_to_carol(name).await;
}

/// Bob's 100 to the first copy died with the primary. He answers the survivor's
/// copy with it and rings past the deadline: his hop is alive, and keeps the call.
#[tokio::test(start_paused = true)]
async fn a_hop_that_answers_the_survivors_copy_keeps_the_call() {
    let name = "slow-hop-taken-over";
    let mut call = Dialled::start(name).await;
    call.at_bob.respond(100, "Trying").await;
    call.taken_over().await;
    call.bob.drain().await;
    call.at_bob.respond(100, "Trying").await;
    call.fh.advance(DEAD_HOP + DEAD_HOP).await;
    call.at_bob.respond(180, "Ringing").await;
    call.call.expect(180).await;
    call.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    call.call.expect(200).await;
    let dialog = call.call.ack().await;
    call.bob.receive("ACK").await;
    call.hung_up(dialog, name, false).await;
}
