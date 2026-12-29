//! **A re-INVITE whose sender is already answered still ends at its target
//! after the loss of a worker.** The call is up and a re-INVITE relayed to one
//! party is settled for its sender: its target hung up after transferring the
//! call (RFC 3261 §15.1.2), or a service refused it. The target still owes his
//! final, and may be owed the CANCEL. The worker is lost there. Whichever
//! worker serves the call next ACKs his final (§17.1.1.3), sends the CANCEL on
//! his provisional and not before (§9.1), and tells the sender nothing more. A
//! re-INVITE of the stack's own that ended at Timer B draws the same ACK.
//!
//! ```text
//!   alice ──re-INVITE──▶ b1 ──re-INVITE──▶ bob
//!   alice ◀──487──────── b1 ◀──BYE──────── bob      alice talks to charlie
//!                         ✗ b1 is lost
//!   b1 restarted, or b2 ◀──487── bob
//!                        ──ACK──▶ bob
//! ```
//!
//! The timing axes: the loss 500 ms after the last turn, its record
//! replicated, or, in one cell, as the backup applied the refusal's turn and
//! before its messages left; the restarted worker keeps its address and no
//! proxy or peer is told, the death is announced at once, or the proxy alone
//! reads it and the target's own response brings the call to the backup. The
//! sync level is `applied`; no verdict here depends on in-order draining.
//!
//! Beyond the failover sweep: a loss after a re-INVITE's sender is answered
//! and before its target is done.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to_processing_refer};
use b2bua::decision::{CallDecisionEngine, NewCallResponse, ScriptedDecisionEngine};
use b2bua::repl::SyncLevel;
use failover_harness::{
    FailoverHarness, ProxySut, ReplicatedB2buaSut, TurnAt, TurnPoint, WorkerHealth,
};
use scenario_harness::{Agent, ClientReinvite, Dialog, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

use crate::departure_support::{bring_up_deciding, call_id_placed_on};
use crate::inflight_resend::{reboot_and_reclaim, settle_to_one_cdr, KILL_SETTLE, REPLICATE};
use crate::transfer::transferee_answers;

mod ack_never_left;
mod ack_on_the_invites_route;
mod her_own_cancel;
mod past_timer_b;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
/// Bob's description one version past [`ANSWER`].
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
const CHARLIE_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n";
/// Alice's answer to the re-INVITE moving her onto charlie.
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 0\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const CHARLIE: &str = "127.0.0.1:5071";

/// The worker the call is placed on, which is lost.
const PRIMARY: &str = "b1";

/// How long the lost worker is down before anything serves the call again.
const DOWN: Duration = Duration::from_millis(400);

/// Past every round trip of one step, the backup's apply included.
const SETTLED: Duration = Duration::from_millis(200);

/// Past the Timer B of a re-INVITE nothing answered, and inside the 64·T1 its
/// transaction is held after it.
const PAST_TIMER_B: Duration = Duration::from_secs(36);

/// Past every hold of a client INVITE transaction, a final's 64·T1 included.
const TXN_OVER: Duration = Duration::from_secs(70);

/// No keepalive probe rides a test.
const KEEPALIVE_PAST_THE_TEST_SEC: i64 = 3_000;

/// A service that refuses the re-INVITE an INFO's sender has pending, and that
/// re-INVITEs the callee itself on the caller's MESSAGE, keeping the call when
/// that re-INVITE times out.
mod refusing {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use b2bua_sdk::model::Body;
    use call::helpers::invite_relay;

    const RENEGOTIATE: &str = "refusing-renegotiate";

    fn accepted() -> RuleAction {
        RuleAction::Respond { status: 200, reason: "OK".into(), body: vec![], content_type: None }
    }

    /// The relayed re-INVITE pending on any leg, by leg and CSeq number.
    fn pending(ctx: &RuleContext) -> Option<(String, i64)> {
        std::iter::once(ctx.call.a_leg()).chain(ctx.call.b_legs()).find_map(|leg| {
            let relay = leg.dialogs.iter().find_map(invite_relay)?;
            Some((leg.leg_id.clone(), relay.outbound_cseq))
        })
    }

    fn refuse(ctx: &RuleContext) -> Option<RuleHandleResult> {
        let (leg_id, outbound_cseq) = pending(ctx)?;
        Some(RuleHandleResult::new(vec![
            accepted(),
            RuleAction::RejectPendingReinvite {
                leg_id,
                outbound_cseq,
                status: 488,
                reason: "Not Acceptable Here".into(),
            },
        ]))
    }

    fn renegotiate(ctx: &RuleContext) -> Option<RuleHandleResult> {
        let callee = ctx.call.b_legs().first()?.leg_id.clone();
        Some(RuleHandleResult::new(vec![
            accepted(),
            RuleAction::SendRequestToLeg {
                leg_id: callee,
                method: "INVITE".into(),
                body: Some(Body::from_leg(super::REOFFER.as_bytes().to_vec(), "a")),
                headers: vec![],
            },
        ]))
    }

    fn sent_here(ctx: &RuleContext) -> bool {
        ctx.timed_out_record().is_some_and(|r| r.author.as_deref() == Some(RENEGOTIATE))
    }

    fn rule(
        id: &'static str,
        matcher: Match,
        handle: fn(&RuleContext) -> Option<RuleHandleResult>,
    ) -> RuleDefinition {
        RuleDefinition {
            id,
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher,
            handle,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![
            rule(
                "refusing-refuse",
                Match::request().method("INFO").filter(|ctx| pending(ctx).is_some()),
                refuse,
            ),
            rule(RENEGOTIATE, Match::request().method("MESSAGE"), renegotiate),
            rule("refusing-keep", Match::timeout().filter(sent_here), |_ctx| {
                Some(RuleHandleResult::new(vec![]))
            }),
        ]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn services() -> Vec<ServiceDef> {
        vec![ServiceDef { id: "refusing", init, rules }]
    }
}

fn no_service() -> Vec<b2bua::rules::ServiceDef> {
    Vec::new()
}

/// What serves the call after its worker is lost.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    /// The worker itself, restarted at its address.
    Restarted,
    /// Its backup, told of the death.
    Backup,
    /// Its backup, told nothing: the next message of the call brings it there.
    BackupOnAMessage,
}

/// Every call to bob, transfers allowed.
fn decision() -> Arc<dyn CallDecisionEngine> {
    let engine = ScriptedDecisionEngine::builder()
        .fallback(|_req| NewCallResponse::Route(route_to_processing_refer("127.0.0.1", 5070)))
        .on_refer(default_call_refer);
    Arc::new(engine.build())
}

/// The call of alice to bob, placed on [`PRIMARY`].
struct Scene {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    proxy: ProxySut,
    b1: ReplicatedB2buaSut,
    b2: ReplicatedB2buaSut,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
    call_ref: String,
    down: bool,
}

impl Scene {
    async fn answered(name: &str, services: fn() -> Vec<b2bua::rules::ServiceDef>) -> Self {
        Self::answered_deciding(name, services, decision()).await
    }

    /// [`Self::answered`], the call decided by `decision`.
    async fn answered_deciding(
        name: &str,
        services: fn() -> Vec<b2bua::rules::ServiceDef>,
        decision: Arc<dyn CallDecisionEngine>,
    ) -> Self {
        let mut fh = FailoverHarness::new(name, &["b1", "b2"])
            .with_sync_level(SyncLevel::Applied)
            .with_worker_services(services)
            .with_worker_tune(|c| c.keepalive_interval_sec = KEEPALIVE_PAST_THE_TEST_SEC);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let (proxy, b1, b2) = bring_up_deciding(&mut fh, decision).await;
        let invite = alice.invite(&bob).with_sdp(OFFER);
        let placed = invite.identity(call_id_placed_on(PRIMARY, "settled"), "settled-tag");
        let mut call = placed.through(proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let bob_dialog = uas.dialog();
        fh.advance(REPLICATE).await;
        let call_ref = b2.scan_one_backed_up(PRIMARY).await.expect("the call replicated");
        Self { fh, alice, bob, proxy, b1, b2, alice_dialog, bob_dialog, call_ref, down: false }
    }

    /// The worker's process dies with its memory, told to no one.
    fn worker_lost(&mut self) {
        self.fh.mark(PRIMARY, None, "crash", "the worker serving the call dies");
        self.b1.crash();
        self.down = true;
    }

    /// `next` serves the call, or will on its next message.
    async fn served_again(&mut self, next: Next) {
        match next {
            Next::Restarted => {
                self.fh.advance(DOWN).await;
                self.fh.mark(PRIMARY, None, "reboot", "it restarts empty at the same address");
                self.b1.restart_in_place().await;
                let serves = async || self.b1.is_ready() && self.b1.serves(&self.call_ref);
                let step = Duration::from_millis(50);
                let served = self.fh.pump_until(step, Duration::from_secs(5), serves).await;
                assert!(served, "the restarted worker takes the call back");
                self.down = false;
            }
            Next::Backup => {
                self.proxy.set_health(PRIMARY, WorkerHealth::Dead);
                self.b2.simulate_peer_removed(PRIMARY);
                self.fh.advance(KILL_SETTLE).await;
            }
            Next::BackupOnAMessage => {
                self.proxy.tell_no_dead_verdict();
                self.proxy.set_health(PRIMARY, WorkerHealth::Dead);
                self.fh.advance(KILL_SETTLE).await;
                assert!(!self.b2.serves(&self.call_ref), "nothing brought the call yet");
            }
        }
    }

    /// The last turn replicated, the worker is lost and `next` serves the call.
    async fn through_the_loss(&mut self, next: Next) {
        self.fh.advance(REPLICATE).await;
        self.worker_lost();
        self.served_again(next).await;
    }

    /// How many messages opening with `start` reached `party` for the INVITE
    /// numbered `cseq`.
    fn reached(&self, party: &Agent, start: &str, cseq: u32) -> usize {
        let parser = CustomParser::new();
        let entries = self.fh.sip_entries();
        let to_party = entries.iter().filter(|e| e.to == party.addr() && e.opens_with(start));
        to_party
            .filter(|e| match parser.parse(&e.raw) {
                Ok(SipMessage::Request(r)) => r.cseq().seq() == cseq,
                Ok(SipMessage::Response(r)) => {
                    r.cseq().seq() == cseq && *r.cseq().method() == Method::Invite
                }
                Err(_) => false,
            })
            .count()
    }

    /// How many messages opening with `start` reached `party`.
    fn reached_any(&self, party: &Agent, start: &str) -> usize {
        let entries = self.fh.sip_entries();
        entries.iter().filter(|e| e.to == party.addr() && e.opens_with(start)).count()
    }

    /// The finals `party` sent to its INVITE numbered `cseq`, copies included.
    fn finals_sent(&self, party: &Agent, cseq: u32) -> usize {
        let parser = CustomParser::new();
        let entries = self.fh.sip_entries();
        let from_party = entries.iter().filter(|e| e.from == party.addr());
        from_party
            .filter(|e| match parser.parse(&e.raw) {
                Ok(SipMessage::Response(r)) => {
                    r.status() >= 200
                        && r.cseq().seq() == cseq
                        && *r.cseq().method() == Method::Invite
                }
                _ => false,
            })
            .count()
    }

    /// What reached `party` so far, copies counted once and ACKs left out: a
    /// worker that takes a call over repeats its last answers and ACKs.
    fn heard(&self, party: &Agent) -> BTreeSet<(String, Option<u32>)> {
        let entries = self.fh.sip_entries();
        let to_party = entries.iter().filter(|e| e.to == party.addr() && !e.opens_with("ACK "));
        to_party.map(|e| (e.start_line(), sip_message::sniff::cseq_number(&e.raw))).collect()
    }

    /// `target` ends the re-INVITE `held` with `status`: every copy of that
    /// final is ACKed, none repeated for want of an ACK, and `sender` hears of
    /// it nothing.
    async fn target_is_acked(
        &self,
        (target, held): (&Agent, &mut ServerTxn),
        status: u16,
        sender: &Agent,
    ) {
        let answered = format!("SIP/2.0 {status} ");
        let heard = (self.heard(sender), self.reached_any(sender, &answered));
        held.respond(status, "Request Terminated").await;
        self.fh.advance(SETTLED).await;
        let cseq = held.request().cseq().seq();
        let sent = self.finals_sent(target, cseq);
        assert_eq!(self.reached(target, "ACK ", cseq), sent, "each of his finals is ACKed");
        target.sight_queued().await;
        assert!(!target.repeat_unacked_finals().await, "he awaits no ACK");
        let since = (self.heard(sender), self.reached_any(sender, &answered));
        assert_eq!(since, heard, "its sender hears nothing more, no copy of it either");
    }

    /// `target` answers the re-INVITE `held` with a first provisional, takes
    /// its CANCEL, and ends it 487.
    async fn target_is_cancelled_on(
        &self,
        (target, held): (&Agent, &mut ServerTxn),
        provisional: (u16, &str),
        sender: &Agent,
    ) {
        let cseq = held.request().cseq().seq();
        assert_eq!(self.reached(target, "CANCEL ", cseq), 0, "none ahead of his provisional");
        let heard = self.heard(sender);
        held.respond(provisional.0, provisional.1).await;
        target.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
        self.fh.advance(SETTLED).await;
        assert_eq!(self.heard(sender), heard, "its sender hears of no provisional");
        self.target_is_acked((target, held), 487, sender).await;
    }

    /// The call is over on both workers, a worker still down back first.
    async fn ends(mut self, name: &str, others: &[&Agent]) {
        self.fh.advance(TXN_OVER).await;
        if self.down {
            let (b1, b2) = (&mut self.b1, &self.b2);
            reboot_and_reclaim(&mut self.fh, b1, b2, PRIMARY, &self.proxy).await;
        }
        let nodes = [&self.b1, &self.b2];
        let peers: Vec<&Agent> =
            [&self.alice, &self.bob].into_iter().chain(others.iter().copied()).collect();
        settle_to_one_cdr(&self.fh, &peers, &nodes, &self.call_ref).await;
        self.fh.assert_sip_rfc_clean(name);
        self.fh.tear_down().await;
    }

    /// Alice hangs up on bob.
    async fn alice_hangs_up(mut self, name: &str) {
        scenario_harness::callflow::hangup(&mut self.alice_dialog, &self.bob).await;
        self.ends(name, &[]).await;
    }
}

/// Alice's re-INVITE waits at bob, who transferred her to charlie and hung up:
/// she holds its 487 and talks to charlie.
struct Transferred {
    s: Scene,
    charlie: Agent,
    charlie_dialog: Dialog,
    /// Alice's re-INVITE as bob holds it.
    at_bob: ServerTxn,
}

impl Transferred {
    /// `trying`: bob sent 100 for her re-INVITE, and took its CANCEL.
    async fn away_from_bob(name: &str, trying: bool) -> Self {
        let mut s = Scene::answered(name, no_service).await;
        let charlie = s.fh.agent("charlie", CHARLIE).await.transfer_target();
        let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
        let mut at_bob = s.bob.receive("INVITE").await;
        if trying {
            at_bob.respond(100, "Trying").await;
        }
        let x_api_call =
            r#"{"refer_key":"refer-allow-c","destination":{"host":"127.0.0.1","port":5071}}"#;
        let mut refer = s
            .bob_dialog
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &format!("<sip:charlie@{CHARLIE}>"))
            .with_header("X-Api-Call", x_api_call)
            .send()
            .await;
        refer.expect(202).await;
        s.bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut dialled = charlie.receive("INVITE").await;
        dialled.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
        charlie.receive("ACK").await;
        let charlie_dialog = dialled.dialog();
        s.bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut c_realign = charlie.receive("INVITE").await;

        s.bob_dialog.bye().await.expect(200).await;
        hers.expect(487).await;
        if trying {
            s.bob.receive("CANCEL").await.respond(200, "OK").await;
        }
        s.fh.advance(SETTLED).await;
        c_realign.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
        let mut a_realign = s.alice.receive("INVITE").await;
        transferee_answers(&mut a_realign, &s.alice, &charlie, ALICE_THIRD).await;
        Self { s, charlie, charlie_dialog, at_bob }
    }

    /// Alice's INFO reaches charlie through the worker that serves the call.
    async fn alice_talks_to_charlie(&mut self) {
        let mut info = self.s.alice_dialog.request(InDialogMethod::Info, None).await;
        self.charlie.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
    }

    /// Charlie hangs up on alice.
    async fn charlie_hangs_up(mut self, name: &str) {
        let mut bye = self.charlie_dialog.bye().await;
        self.s.alice.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        self.s.ends(name, &[&self.charlie]).await;
    }
}

/// Bob, who hung up, ends alice's re-INVITE 487 after the loss.
async fn he_hung_up_and_answers(name: &str, trying: bool, next: Next) {
    let mut t = Transferred::away_from_bob(name, trying).await;
    t.s.through_the_loss(next).await;
    t.s.target_is_acked((&t.s.bob, &mut t.at_bob), 487, &t.s.alice).await;
    t.alice_talks_to_charlie().await;
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_from_a_target_who_hung_up_is_acked_by_the_restarted_worker() {
    he_hung_up_and_answers("settled-487-restart", false, Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_from_a_target_who_hung_up_is_acked_by_the_backup() {
    he_hung_up_and_answers("settled-487-backup", false, Next::Backup).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_from_a_target_who_hung_up_brings_the_call_to_the_backup_and_is_acked() {
    he_hung_up_and_answers("settled-487-reactive", false, Next::BackupOnAMessage).await;
}

/// He took the CANCEL before the loss.
#[tokio::test(start_paused = true)]
async fn the_487_a_cancel_drew_before_the_loss_is_acked_after_it() {
    he_hung_up_and_answers("settled-487-cancelled-restart", true, Next::Restarted).await;
    he_hung_up_and_answers("settled-487-cancelled-backup", true, Next::Backup).await;
}

/// Bob, who hung up with nothing sent for alice's re-INVITE, sends a 100 for
/// it after the loss, the call served again by `next` on her INFO where
/// `served` says, else brought there by that 100.
async fn he_hung_up_and_tries(name: &str, next: Next, served: bool) {
    let mut t = Transferred::away_from_bob(name, false).await;
    t.s.through_the_loss(next).await;
    if served {
        t.alice_talks_to_charlie().await;
    }
    let trying = (100, "Trying");
    t.s.target_is_cancelled_on((&t.s.bob, &mut t.at_bob), trying, &t.s.alice).await;
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn the_cancel_held_at_the_loss_leaves_on_his_100_from_the_restarted_worker() {
    he_hung_up_and_tries("settled-cancel-restart", Next::Restarted, true).await;
}

#[tokio::test(start_paused = true)]
async fn the_cancel_held_at_the_loss_leaves_on_his_100_from_the_backup() {
    he_hung_up_and_tries("settled-cancel-backup", Next::Backup, true).await;
}

#[tokio::test(start_paused = true)]
async fn a_100_brings_the_call_to_the_backup_whose_cancel_leaves() {
    he_hung_up_and_tries("settled-cancel-reactive", Next::BackupOnAMessage, false).await;
}

/// Bob's 200 crosses the CANCEL held for him: it is ACKed bare, as with no loss,
/// and alice holds her 487 alone.
async fn he_hung_up_and_accepts(name: &str, next: Next) {
    let mut t = Transferred::away_from_bob(name, false).await;
    t.s.through_the_loss(next).await;
    let heard = t.s.heard(&t.s.alice);
    t.at_bob.respond(200, "OK").with_sdp(BOB_SECOND).await;
    let ack = t.s.bob.receive_absorbing("ACK", &["INVITE"]).await;
    assert!(ack.request().body().is_empty(), "his 200 answered her offer");
    t.s.fh.advance(SETTLED).await;
    assert_eq!(t.s.reached_any(&t.s.bob, "BYE "), 0, "he hung up: his 200 draws no BYE");
    t.s.bob.sight_queued().await;
    assert!(!t.s.bob.repeat_unacked_finals().await, "he awaits no ACK");
    assert_eq!(t.s.heard(&t.s.alice), heard, "alice hears nothing more");
    t.alice_talks_to_charlie().await;
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_from_a_target_who_hung_up_is_acked_after_the_loss() {
    he_hung_up_and_accepts("settled-200-restart", Next::Restarted).await;
    he_hung_up_and_accepts("settled-200-backup", Next::Backup).await;
    he_hung_up_and_accepts("settled-200-reactive", Next::BackupOnAMessage).await;
}

/// Bob, who hung up, never answers alice's re-INVITE: its Timer B after the
/// loss, and the hold that follows, end nothing of the call and draw no CANCEL.
async fn he_hung_up_and_stays_silent(name: &str, next: Next) {
    let mut t = Transferred::away_from_bob(name, false).await;
    t.s.through_the_loss(next).await;
    let heard = t.s.heard(&t.s.alice);
    t.s.fh.advance(TXN_OVER).await;
    let cseq = t.at_bob.request().cseq().seq();
    assert_eq!(t.s.reached(&t.s.bob, "CANCEL ", cseq), 0, "he sent no provisional");
    assert_eq!(t.s.heard(&t.s.alice), heard, "alice hears nothing more");
    t.alice_talks_to_charlie().await;
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_target_who_hung_up_and_stays_silent_costs_the_call_nothing() {
    he_hung_up_and_stays_silent("settled-silent-restart", Next::Restarted).await;
    he_hung_up_and_stays_silent("settled-silent-backup", Next::Backup).await;
}

/// A service refuses `hers` 488 on her INFO, its target silent.
async fn refused_by_the_service(dialog: &mut Dialog, hers: &mut ClientReinvite) {
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    info.expect(200).await;
    hers.expect(488).await;
}

/// Both parties stay in the call: the target of a refused re-INVITE rings after
/// the loss and is CANCELled. Then the caller is the target, and a restarted
/// worker is lost again; the backup, the one worker left, is not.
async fn refused_and_rings(name: &str, next: Next) {
    let mut s = Scene::answered(name, refusing::services).await;
    let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    refused_by_the_service(&mut s.alice_dialog, &mut hers).await;
    s.through_the_loss(next).await;
    s.target_is_cancelled_on((&s.bob, &mut at_bob), (180, "Ringing"), &s.alice).await;

    let mut his = s.bob_dialog.reinvite(Some(BOB_SECOND)).await;
    let mut at_alice = s.alice.receive("INVITE").await;
    refused_by_the_service(&mut s.bob_dialog, &mut his).await;
    if next == Next::Restarted {
        s.through_the_loss(next).await;
    }
    s.target_is_cancelled_on((&s.alice, &mut at_alice), (180, "Ringing"), &s.bob).await;
    s.alice_hangs_up(name).await;
}

/// Both parties stay in the call and the target of a refused re-INVITE answers
/// nothing: his dialog ends at its Timer B (RFC 3261 §14.1) and the call with
/// it, `lost` naming who serves it after a loss, or with no loss.
async fn refused_and_silent(name: &str, lost: Option<Next>) {
    let mut s = Scene::answered(name, refusing::services).await;
    let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
    s.bob.receive("INVITE").await;
    refused_by_the_service(&mut s.alice_dialog, &mut hers).await;
    if let Some(next) = lost {
        s.through_the_loss(next).await;
    }
    s.fh.advance(PAST_TIMER_B).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive_absorbing("BYE", &["INVITE"]).await.respond(200, "OK").await;
    s.ends(name, &[]).await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_never_answered_ends_the_call_as_with_no_loss() {
    refused_and_silent("settled-refused-silent", None).await;
    refused_and_silent("settled-refused-silent-restart", Some(Next::Restarted)).await;
    refused_and_silent("settled-refused-silent-backup", Some(Next::Backup)).await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_ringing_after_a_restart_is_cancelled_on_either_leg() {
    refused_and_rings("settled-refused-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_ringing_at_the_backup_is_cancelled() {
    refused_and_rings("settled-refused-backup", Next::Backup).await;
}

/// Bob rang before the refusal, so its CANCEL is due at once: the worker is
/// lost as the backup applied that turn, before any of it left. The CANCEL
/// leaves from the backup, and alice takes her answers there.
#[tokio::test(start_paused = true)]
async fn a_cancel_recorded_and_never_sent_leaves_from_the_backup() {
    let name = "settled-cancel-never-sent";
    let mut s = Scene::answered(name, refusing::services).await;
    let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    at_bob.respond(180, "Ringing").await;
    hers.expect(180).await;
    s.fh.advance(REPLICATE).await;

    let turn = s.fh.turn_points().turns(&s.call_ref).len() + 1;
    let applied = s.fh.turn_points().arm(TurnAt { turn, point: TurnPoint::Applied });
    let mut info = s.alice_dialog.request(InDialogMethod::Info, None).await;
    let held = applied.await.expect("the backup applies the refusal");
    s.worker_lost();
    held.release();
    s.served_again(Next::Backup).await;

    s.bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
    hers.expect(488).await;
    info.expect(200).await;
    s.target_is_acked((&s.bob, &mut at_bob), 487, &s.alice).await;
    s.alice_hangs_up(name).await;
}

/// The stack's own re-INVITE drew nothing from bob by its Timer B, and the
/// service kept the call. He refuses it after the loss.
async fn ended_at_timer_b(name: &str, next: Next) {
    let mut s = Scene::answered(name, refusing::services).await;
    let mut message = s.alice_dialog.request(InDialogMethod::Message, None).await;
    message.expect(200).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    s.fh.advance(PAST_TIMER_B).await;
    let cseq = at_bob.request().cseq().seq();
    let sent = s.reached(&s.bob, "INVITE ", cseq);
    s.through_the_loss(next).await;
    s.target_is_acked((&s.bob, &mut at_bob), 487, &s.alice).await;
    assert_eq!(s.reached(&s.bob, "INVITE ", cseq), sent, "an ended INVITE is not sent again");
    s.alice_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn the_final_of_an_own_reinvite_ended_at_timer_b_is_acked_by_the_restarted_worker() {
    ended_at_timer_b("settled-timer-b-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn the_final_of_an_own_reinvite_ended_at_timer_b_is_acked_by_the_backup() {
    ended_at_timer_b("settled-timer-b-backup", Next::Backup).await;
    ended_at_timer_b("settled-timer-b-reactive", Next::BackupOnAMessage).await;
}
