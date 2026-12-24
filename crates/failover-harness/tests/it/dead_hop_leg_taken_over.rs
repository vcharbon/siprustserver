//! **A dead hop's leg holds no release on the copy that takes the call
//! over.** The callee first dialled answers nothing, not even a 100: its hop
//! is reported dead at the first-response deadline (ADR-0044), the failure
//! consult reroutes the call, and the dead leg's CANCEL is held for a
//! provisional (RFC 3261 §9.1). The record says so, and replicates. When the
//! serving node dies, the survivor rebuilds the dead leg's transaction with
//! that CANCEL held (ADR-0058) and serves the caller's BYE: the call waits on
//! nothing from the dead hop and is released at once, with one CDR, and no
//! CANCEL ever reaches the hop that answered nothing.
//!
//! Beyond the failover sweep: a rerouted call with a dead first hop, taken over.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use failover_harness::{
    total_cdrs_for, worker_ordinals, FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth,
};
use scenario_harness::agent::{Agent, Dialog};
use scenario_harness::ServerTxn;

use crate::departure_support::{bring_up_deciding, kill_announced, placed, CountedDecision};
use crate::inflight_resend::{
    crash_serving_node, reboot_and_reclaim, settle_to_one_cdr, split_mut, survivor_of, REPLICATE,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
pub(crate) const ANSWER: &str = "v=0\r\no=carol 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const CAROL: &str = "127.0.0.1:5071";

/// The default first-response deadline, and a margin past it.
const DEAD_HOP: Duration = Duration::from_millis(5_300);

/// The longest the CDR may follow the caller's BYE: the turns that relay and
/// answer it, far under the terminating backstop.
const PROMPT_MS: i64 = 1_000;

/// Past the end of the dead hop's INVITE transaction the survivor rebuilt:
/// Timer B, then the give-up's 64·T1 hold (RFC 3261 §17.1.1.2).
const TXN_OVER: Duration = Duration::from_secs(70);

/// Routes to bob with a callback context; a failure fails over to carol.
fn failing_over() -> Arc<dyn CallDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_| {
                let mut r = route_to("127.0.0.1", 5070);
                r.callback_context = Some("dead-hop-ctx".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|req| {
                assert_eq!(req.failure.timeout_kind.as_deref(), Some("response"));
                CallTreatment::Route(route_to("127.0.0.1", 5071))
            })
            .build(),
    )
}

#[tokio::test(start_paused = true)]
async fn a_taken_over_call_whose_first_hop_was_dead_is_released_when_it_ends() {
    let name = "dead-hop-leg-taken-over";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let carol = fh.agent("carol", CAROL).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_deciding(&mut fh, failing_over()).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let dead = bob.receive("INVITE").await;
    let (pri_ord, _) = worker_ordinals(dead.request());
    fh.advance(DEAD_HOP).await;
    let mut uas = carol.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    fh.advance(REPLICATE).await;
    let call_ref = survivor_of(&pri_ord, &w_b1, &w_b2).scan_one_backed_up(&pri_ord).await;
    let call_ref = call_ref.expect("the rerouted call replicated");

    let (primary, _) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    fh.mark(&pri_ord, None, "crash", "the serving node dies with the dead hop's CANCEL held");
    primary.crash();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    survivor_of(&pri_ord, &w_b1, &w_b2).simulate_peer_removed(&pri_ord);
    fh.advance(Duration::from_millis(300)).await;

    let hung_up = fh.now_ms();
    scenario_harness::callflow::hangup(&mut dialog, &carol).await;
    while total_cdrs_for(&[&w_b1, &w_b2], &call_ref) == 0 && fh.now_ms() - hung_up < PROMPT_MS {
        fh.advance(Duration::from_millis(50)).await;
    }
    let released = fh.now_ms() - hung_up;
    assert_eq!(total_cdrs_for(&[&w_b1, &w_b2], &call_ref), 1, "the survivor writes the CDR");
    assert!(released < PROMPT_MS, "released {released} ms after the BYE, not at the backstop");

    fh.advance(TXN_OVER).await;
    settle_to_one_cdr(&fh, &[&alice, &bob, &carol], &[&w_b1, &w_b2], &call_ref).await;
    let bob_addr = bob.addr();
    let cancelled =
        fh.sip_entries().iter().any(|e| e.to == bob_addr && e.raw.starts_with(b"CANCEL "));
    assert!(!cancelled, "no CANCEL to a hop that answered nothing (RFC 3261 §9.1)");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// Between two instants of the dead hop's INVITE no timer shares: its Timer B
/// is 64·T1 from its send (RFC 3261 §17.1.1.2), the give-up's hold 64·T1 more.
pub(crate) const PAST_TIMER_B: Duration = Duration::from_secs(36);

/// Past Timer B and the give-up's hold, counted from the INVITE's send.
pub(crate) const PAST_THE_HOLD: Duration = Duration::from_secs(66);

/// A call answered by carol after bob's hop drew nothing, on its primary.
pub(crate) struct Rerouted {
    pub(crate) fh: FailoverHarness,
    alice: Agent,
    pub(crate) bob: Agent,
    carol: Agent,
    proxy: ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    dialog: Dialog,
    pri_ord: String,
    call_ref: String,
    dialled_at_ms: i64,
    /// The INVITE the dead hop took and never answered.
    pub(crate) at_the_dead_hop: ServerTxn,
}

impl Rerouted {
    pub(crate) async fn answered_by_carol(name: &str) -> Self {
        Self::answered_by_carol_on(FailoverHarness::new(name, &["b1", "b2"])).await
    }

    pub(crate) async fn answered_by_carol_on(mut fh: FailoverHarness) -> Self {
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let carol = fh.agent("carol", CAROL).await;
        let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, failing_over()).await;

        let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
        call.expect(100).await;
        let dead = bob.receive("INVITE").await;
        let dialled_at_ms = fh.now_ms();
        let (pri_ord, _) = worker_ordinals(dead.request());
        fh.advance(DEAD_HOP).await;
        let mut uas = carol.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let dialog = call.ack().await;
        carol.receive("ACK").await;
        fh.advance(REPLICATE).await;
        let call_ref = survivor_of(&pri_ord, &w_b1, &w_b2).scan_one_backed_up(&pri_ord).await;
        let call_ref = call_ref.expect("the rerouted call replicated");
        Self {
            fh,
            alice,
            bob,
            carol,
            proxy,
            w_b1,
            w_b2,
            dialog,
            pri_ord,
            call_ref,
            dialled_at_ms,
            at_the_dead_hop: dead,
        }
    }

    /// Move the clock to `after` the send of the dead hop's INVITE.
    pub(crate) async fn advance_past_the_dial(&self, after: Duration) {
        let at = self.dialled_at_ms + i64::try_from(after.as_millis()).expect("a short span");
        let left = u64::try_from(at - self.fh.now_ms()).expect("an instant to come");
        self.fh.advance(Duration::from_millis(left)).await;
    }

    pub(crate) async fn kill_the_primary(&mut self) -> u64 {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        kill_announced(&mut self.fh, primary, survivor, &self.pri_ord, &self.proxy).await
    }

    pub(crate) async fn primary_restarts_before_any_verdict(&mut self) {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        crash_serving_node(&mut self.fh, primary, survivor, &self.pri_ord);
        self.primary_returns().await;
    }

    /// The primary restarts and is ready itself, its endpoint not: it parks the
    /// call, its transactions not rebuilt. The proxy hands it responses again.
    pub(crate) async fn primary_restarts_and_parks(&mut self) {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        crash_serving_node(&mut self.fh, primary, survivor, &self.pri_ord);
        let new_addr = primary.reboot().await;
        self.proxy.set_address(&self.pri_ord, new_addr);
        self.fh.note_worker_rebound(&self.pri_ord, new_addr);
        self.fh.flap_not_ready(&self.pri_ord);
        let step = Duration::from_millis(100);
        let parked = async || primary.is_ready() && primary.parks(&self.call_ref);
        assert!(self.fh.pump_until(step, Duration::from_secs(8), parked).await, "parked");
        self.proxy.set_health(&self.pri_ord, WorkerHealth::Unknown);
    }

    pub(crate) fn primary_is_routable(&mut self) {
        self.fh.flap_ready(&self.pri_ord);
        self.primary_is_read_alive();
    }

    async fn primary_returns(&mut self) {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        reboot_and_reclaim(&mut self.fh, primary, survivor, &self.pri_ord, &self.proxy).await;
    }

    /// The proxy reads the primary dead while it runs.
    pub(crate) fn primary_is_read_dead(&self) {
        self.proxy.set_health(&self.pri_ord, WorkerHealth::Dead);
    }

    pub(crate) fn primary_is_read_alive(&self) {
        self.proxy.set_health(&self.pri_ord, WorkerHealth::Alive);
    }

    /// Every replication stream between the two workers ends.
    pub(crate) fn workers_are_cut_apart(&mut self) {
        self.fh.cut_streams("b1", "b2");
    }

    pub(crate) fn workers_meet_again(&mut self) {
        self.fh.heal("b1", "b2");
    }

    pub(crate) fn survivor(&self) -> &ReplicatedB2buaSut {
        survivor_of(&self.pri_ord, &self.w_b1, &self.w_b2)
    }

    /// How many INVITEs were sent to the dead hop so far.
    pub(crate) fn dials_of_the_dead_hop(&self) -> usize {
        let bob = self.bob.addr();
        self.fh
            .sip_entries()
            .iter()
            .filter(|e| e.to == bob && e.raw.starts_with(b"INVITE "))
            .count()
    }

    /// The caller hangs up on carol; one CDR, nothing left on any node.
    pub(crate) async fn hang_up(mut self, name: &str) {
        scenario_harness::callflow::hangup(&mut self.dialog, &self.carol).await;
        self.fh.advance(TXN_OVER).await;
        let peers = [&self.alice, &self.bob, &self.carol];
        settle_to_one_cdr(&self.fh, &peers, &[&self.w_b1, &self.w_b2], &self.call_ref).await;
        self.fh.assert_sip_rfc_clean(name);
        self.fh.tear_down().await;
        drop(self.proxy);
    }
}

/// Past its Timer B the dead hop's INVITE is over (RFC 3261 §17.1.1.2): the
/// call has nothing in flight, so the loss of its primary leaves it to its
/// next request, and the hop, alive again or not, is never dialled again.
#[tokio::test(start_paused = true)]
async fn an_invite_past_its_timer_b_is_not_sent_again_by_the_survivor() {
    let name = "dead-hop-past-timer-b-taken-over";
    let mut call = Rerouted::answered_by_carol(name).await;
    call.advance_past_the_dial(PAST_TIMER_B).await;
    let dials = call.dials_of_the_dead_hop();

    let hydrated_before = call.kill_the_primary().await;
    call.fh.advance(REPLICATE).await;
    assert_eq!(call.dials_of_the_dead_hop(), dials, "the ended INVITE is not sent again");
    let hydrated = call.survivor().metrics().repl_takeover_hydrated_total();
    assert_eq!(
        hydrated, hydrated_before,
        "a call with nothing in flight waits for its next request"
    );

    call.hang_up(name).await;
}

/// The same instant met by the primary's own return: the reclaim reads the
/// INVITE over as the survivor does.
#[tokio::test(start_paused = true)]
async fn an_invite_past_its_timer_b_is_not_sent_again_by_the_returned_primary() {
    let name = "dead-hop-past-timer-b-reclaimed";
    let mut call = Rerouted::answered_by_carol(name).await;
    call.advance_past_the_dial(PAST_TIMER_B).await;
    let dials = call.dials_of_the_dead_hop();

    call.primary_restarts_before_any_verdict().await;
    assert_eq!(call.dials_of_the_dead_hop(), dials, "the ended INVITE is not sent again");

    call.hang_up(name).await;
}

/// The dead hop dialled by the takeover copy, the primary back past that
/// INVITE's Timer B: taking the call from its copy, it reads the INVITE over
/// too.
#[tokio::test(start_paused = true)]
async fn a_copys_invite_past_its_timer_b_is_not_sent_again_by_the_returned_primary() {
    let name = "dead-hop-of-the-copy-past-timer-b";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let carol = fh.agent("carol", CAROL).await;
    let (decision, _) = CountedDecision::counting(failing_over(), Duration::from_secs(1));
    let (proxy, mut w_b1, mut w_b2) = bring_up_deciding(&mut fh, decision).await;

    let mut invite = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    invite.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    kill_announced(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    let at_the_dead_hop = bob.receive("INVITE").await;
    let dialled_at_ms = fh.now_ms();
    fh.advance(DEAD_HOP).await;
    let mut uas = carol.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    invite.expect(200).await;
    let dialog = invite.ack().await;
    carol.receive("ACK").await;
    let mut call = Rerouted {
        fh,
        alice,
        bob,
        carol,
        proxy,
        w_b1,
        w_b2,
        dialog,
        pri_ord,
        call_ref,
        dialled_at_ms,
        at_the_dead_hop,
    };
    call.advance_past_the_dial(PAST_TIMER_B).await;
    let dials = call.dials_of_the_dead_hop();

    call.primary_returns().await;
    assert_eq!(call.dials_of_the_dead_hop(), dials, "the ended INVITE is not sent again");

    call.hang_up(name).await;
}

/// Inside Timer B the INVITE is in flight: the survivor sends it once more
/// (ADR-0047 D7) on a transaction that ends when the first one would have.
#[tokio::test(start_paused = true)]
async fn an_invite_taken_over_inside_its_timer_b_ends_at_its_own_timer_b() {
    let name = "dead-hop-inside-timer-b-taken-over";
    let mut call = Rerouted::answered_by_carol(name).await;
    let dials = call.dials_of_the_dead_hop();

    call.kill_the_primary().await;
    assert_eq!(call.dials_of_the_dead_hop(), dials + 1, "the INVITE in flight is sent once more");
    call.advance_past_the_dial(PAST_THE_HOLD).await;
    assert_eq!(call.dials_of_the_dead_hop(), dials + 1, "and no more than once");
    assert_eq!(call.survivor().transactions(), 0, "its transaction ended with the first one's");

    call.hang_up(name).await;
}
