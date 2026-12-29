//! **The worker that dialled a hop is lost before the hop says anything.** The
//! worker that serves the call next sends the INVITE again: a live hop answers
//! that copy with its latest provisional (RFC 3261 §17.2.1), and one that stays
//! silent is reported dead at the first-response deadline (ADR-0044), counted
//! from the first copy, so the call goes on to its next route when it would have
//! with no loss. A hop that answered the first copy with its 200 absorbs the
//! others (RFC 6026 §7.1): a deadline about to pass leaves it the time to repeat
//! that 200 (RFC 3261 §13.3.1.4).
//!
//! Beyond the failover sweep: a hop that answers nothing.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut};
use scenario_harness::agent::{Agent, ClientInvite, Dialog};
use scenario_harness::ServerTxn;
use sip_message::Method;

use crate::dead_hop_leg_taken_over::ANSWER;
use crate::departure_support::{
    advance_repeating, bring_up_deciding, first_sent_at, kill_announced, placed, restart_in_place,
    restart_in_place_past_an_answer,
};
use crate::inflight_resend::{settle_to_one_cdr, split_mut, REPLICATE};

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
        let away = Duration::ZERO;
        let (ordinal, proxy) = (&self.pri_ord, &self.proxy);
        restart_in_place(&mut self.fh, primary, survivor, ordinal, proxy, &self.bob, away).await;
    }

    /// Bob answers while the primary is away; it comes back empty and takes the
    /// call back.
    async fn restarted_past_an_answer(&mut self) {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        let at_bob = &mut self.at_bob;
        restart_in_place_past_an_answer(
            &mut self.fh,
            primary,
            survivor,
            &self.pri_ord,
            &self.proxy,
            &self.bob,
            async { at_bob.respond(200, "OK").with_sdp(ANSWER).await },
        )
        .await;
    }

    /// Run the clock to `after` past the INVITE's first copy.
    async fn until_past_the_invite(&self, after: Duration) {
        let at = self.dialled_at(&self.bob).expect("bob was dialled") + after.as_millis() as u64;
        let left = at.saturating_sub(self.fh.now_ms() as u64);
        self.fh.advance(Duration::from_millis(left)).await;
    }

    /// When the first INVITE left for `callee`.
    fn dialled_at(&self, callee: &Agent) -> Option<u64> {
        first_sent_at(&self.fh, callee.addr(), &Method::Invite, |_| true)
    }

    /// The INVITE left again for bob.
    async fn bob_hears_a_copy(&self) {
        assert!(self.bob.drain().await >= 1, "the INVITE leaves again");
    }

    /// Bob's silence sent the call to carol, who answers it.
    async fn goes_on_to_carol(mut self, name: &str) {
        let mut uas = self.carol.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        self.call.expect(200).await;
        let dialog = self.call.ack().await;
        self.carol.receive("ACK").await;
        self.hung_up(dialog, name, true).await;
    }

    /// Bob, alive, rings and answers.
    async fn rings_and_answers(mut self, name: &str) {
        self.at_bob.respond(180, "Ringing").await;
        self.call.expect(180).await;
        self.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
        self.answered_by_bob(name).await;
    }

    /// Bob's 200 reaches the caller, and the call lives until she hangs up.
    async fn answered_by_bob(mut self, name: &str) {
        self.call.expect(200).await;
        let dialog = self.call.ack().await;
        self.bob.receive("ACK").await;
        self.hung_up(dialog, name, false).await;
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
    call.bob_hears_a_copy().await;
    call.fh.advance(DEAD_HOP).await;
    call.goes_on_to_carol(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_hop_is_left_for_the_next_route_by_a_primary_restarted_in_place() {
    let name = "silent-hop-restarted";
    let mut call = Dialled::start(name).await;
    call.restarted_in_place().await;
    call.bob_hears_a_copy().await;
    call.fh.advance(DEAD_HOP).await;
    call.goes_on_to_carol(name).await;
}

/// The deadline runs from the INVITE, whichever worker dialled it: a loss inside
/// it gives the hop no longer.
#[tokio::test(start_paused = true)]
async fn a_silent_hop_is_given_up_on_at_the_deadline_its_first_copy_started() {
    let name = "silent-hop-restarted-late";
    let mut call = Dialled::start(name).await;
    call.until_past_the_invite(Duration::from_secs(2)).await;
    call.restarted_in_place().await;
    call.bob_hears_a_copy().await;
    call.until_past_the_invite(DEAD_HOP).await;
    let given_up = call.dialled_at(&call.carol).expect("carol is dialled past the deadline");
    let after = given_up - call.dialled_at(&call.bob).expect("bob was dialled");
    assert!((5_000..5_300).contains(&after), "bob is given up on {after} ms after his INVITE");
    call.goes_on_to_carol(name).await;
}

/// Bob's 100 died with the primary, which is back a second before the deadline.
/// His answer to the copy it sends takes longer than that: the hop is alive, and
/// keeps the call.
#[tokio::test(start_paused = true)]
async fn a_hop_has_the_time_to_answer_the_copy_sent_just_before_the_deadline() {
    let name = "slow-hop-restarted";
    let mut call = Dialled::start(name).await;
    call.at_bob.respond(100, "Trying").await;
    call.until_past_the_invite(Duration::from_secs(4)).await;
    call.restarted_in_place().await;
    call.until_past_the_invite(Duration::from_millis(5_200)).await;
    call.bob_hears_a_copy().await;
    call.at_bob.respond(100, "Trying").await;
    call.fh.advance(DEAD_HOP).await;
    call.rings_and_answers(name).await;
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
    call.rings_and_answers(name).await;
}

/// Bob answered 100, then 200 while the primary was away: the copy it sends once
/// back draws nothing (RFC 6026 §7.1), and his next 200 is seconds away. The
/// call is his, not carol's.
#[tokio::test(start_paused = true)]
async fn a_hop_that_answered_while_the_primary_was_away_keeps_the_call() {
    let name = "answered-hop-restarted";
    let mut call = Dialled::start(name).await;
    call.at_bob.respond(100, "Trying").await;
    call.until_past_the_invite(Duration::from_secs(1)).await;
    call.restarted_past_an_answer().await;
    advance_repeating(&call.fh, &call.bob, Duration::from_secs(4)).await;
    assert_eq!(call.dialled_at(&call.carol), None, "bob answered: carol is not dialled");
    call.answered_by_bob(name).await;
}
