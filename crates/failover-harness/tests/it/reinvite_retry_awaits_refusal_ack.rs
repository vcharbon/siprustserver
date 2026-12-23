//! **A re-INVITE of the stack's own, sent again, while the stack's refusal of
//! the peer's INVITE awaits its ACK (RFC 3261 §14.1 rule 2).** A promotion's
//! resync re-INVITE is refused 500 with a `Retry-After`; in that wait alice
//! re-INVITEs and the stack refuses her 491. The retry, due before her ACK,
//! waits for it. The wait is saved once as it starts and once as it ends: no
//! turn of the call is saved in between.
//!
//! ```text
//!   her ACK arrives       the retry leaves in that turn
//!   it never arrives      the retry leaves at Timer H (§17.2.1)
//!   it arrives before     the retry leaves at the end of its own wait
//!   the retry is due
//!   the node that took    the survivor has it from the record: the retry
//!   it is lost            leaves at the end of its own wait
//!   the node is lost      the survivor sends the refusal again, and the
//!   before it arrives     retry leaves in the turn of the ACK that draws
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua::decision::{CallDecisionEngine, NewCallResponse, ScriptedDecisionEngine};
use call::features::RelayFirst18xStrategy;
use failover_harness::{
    assert_call_fully_released, total_cdrs_for, worker_ordinals, FailoverHarness, PartitionRole,
    ProxySut, ReplicatedB2buaSut, WorkerHealth,
};
use scenario_harness::{Agent, Dialog, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::reboot_and_reclaim;
use crate::departure_support::{spawn_reactive_proxy, spawn_workers_deciding};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
/// Bob's description in his 183, promoted to alice's 200.
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
/// Bob's description in his 200, another port: the resync offers it alice.
const FINAL: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// Timer H: how long a server INVITE transaction awaits the ACK of its
/// refusal (RFC 3261 §17.2.1).
const TIMER_H_MS: u64 = 32_000;
/// The round trips of one exchange through the proxy, 1 ms a hop.
const HOPS_MS: u64 = 20;

fn promoting() -> Arc<dyn CallDecisionEngine> {
    let route = || route_to_with_18x("127.0.0.1", 5070, RelayFirst18xStrategy::PromotePemTo200);
    let engine = ScriptedDecisionEngine::builder();
    Arc::new(engine.fallback(move |_req| NewCallResponse::Route(route())).build())
}

/// The call whose resync re-INVITE alice refused for now, and whose stack
/// refused a re-INVITE of hers in the wait.
struct Waiting {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    proxy: ProxySut,
    b1: ReplicatedB2buaSut,
    b2: ReplicatedB2buaSut,
    primary: String,
    call_ref: String,
    dialog: Dialog,
    /// The refused resync at alice.
    resync: ServerTxn,
}

impl Waiting {
    /// Alice INVITEs bob, whose promoted 183 answers her; his 200 states
    /// another description, and the resync offering it reaches alice, who
    /// refuses it 500 with `Retry-After: wait_sec`. She re-INVITEs at once and
    /// the stack refuses her 491. Her ACK of it arrives `ack_late` late.
    async fn refused(name: &str, wait_sec: u32, ack_late: Duration) -> Waiting {
        let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let proxy = spawn_reactive_proxy(&fh).await;
        let (b1, b2) = spawn_workers_deciding(&mut fh, promoting()).await;

        let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        let (primary, _) = worker_ordinals(uas.request());
        uas.respond(183, "Session Progress")
            .with_header("P-Early-Media", "sendrecv")
            .with_sdp(EARLY)
            .await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        uas.respond(200, "OK").with_sdp(FINAL).await;
        bob.receive("ACK").await;
        let mut resync = alice.receive("INVITE").await;
        resync
            .respond(500, "Server Internal Error")
            .with_header("Retry-After", &wait_sec.to_string())
            .await;
        alice.receive("ACK").await;

        let mut reinvite: InDialogTxn = dialog.request(InDialogMethod::Invite, Some(OFFER)).await;
        let from: SocketAddr = ALICE.parse().unwrap();
        if ack_late > Duration::ZERO {
            fh.slow_signalling("alice", from, ack_late);
        }
        reinvite.expect(491).await;
        if ack_late > Duration::ZERO {
            fh.advance(Duration::from_millis(1)).await;
            fh.restore_signalling("alice", from);
        }
        let backup = if primary == "b1" { &b2 } else { &b1 };
        let call_ref = backup.scan_one_backed_up(&primary).await.expect("the call replicated");
        Waiting { fh, alice, bob, proxy, b1, b2, primary, call_ref, dialog, resync }
    }

    fn primary(&self) -> &ReplicatedB2buaSut {
        if self.primary == "b1" {
            &self.b1
        } else {
            &self.b2
        }
    }

    fn survivor(&self) -> &ReplicatedB2buaSut {
        if self.primary == "b1" {
            &self.b2
        } else {
            &self.b1
        }
    }

    /// The turns of the call its primary saved so far.
    fn saved(&self) -> i64 {
        let gen = self.primary().call_gen(PartitionRole::Primary, &self.primary, &self.call_ref);
        gen.expect("the primary holds the call")
    }

    /// When each datagram `from` sent since `since` ms left whose start line
    /// begins `start`.
    fn sent_ms(&self, from: SocketAddr, start: &str, since: u64) -> Vec<u64> {
        let entries = self.fh.sip_entries();
        let sent = entries.iter().filter(|e| e.from == from && e.sent_ms >= since);
        sent.filter(|e| e.raw.starts_with(start.as_bytes())).map(|e| e.sent_ms).collect()
    }

    /// When the stack refused alice's re-INVITE.
    fn refused_at_ms(&self) -> u64 {
        self.sent_ms(self.proxy.addr(), "SIP/2.0 491 ", 0)[0]
    }

    /// When each retry left toward alice so far.
    fn retries_ms(&self) -> Vec<u64> {
        self.sent_ms(self.proxy.addr(), "INVITE sip:alice", self.refused_at_ms())
    }

    /// Alice receives the retry of the resync, one CSeq up: with it, when it
    /// left toward her.
    async fn retry(&self) -> (ServerTxn, u64) {
        let retry = self.alice.receive("INVITE").await;
        let refused = self.resync.request();
        assert_eq!(retry.request().cseq().seq(), refused.cseq().seq() + 1, "one CSeq up");
        assert_eq!(retry.request().body(), refused.body(), "it offers what the resync offered");
        (retry, self.retries_ms()[0])
    }

    /// The primary is lost, and the survivor takes the call over on alice's
    /// OPTIONS.
    async fn taken_over(&mut self) {
        self.fh.mark(&self.primary.clone(), None, "crash", "primary down");
        if self.primary == "b1" {
            self.b1.crash();
        } else {
            self.b2.crash();
        }
        self.proxy.set_health(&self.primary, WorkerHealth::Dead);
        self.fh.advance(Duration::from_millis(100)).await;
        let mut options = self.dialog.request(InDialogMethod::Options, None).await;
        self.bob.receive("OPTIONS").await.respond(200, "OK").await;
        options.expect(200).await;
    }

    /// Alice answers the retry, hangs up, and the call is released on both
    /// workers with one CDR, the primary rebooted first where it is `down`.
    async fn ends(mut self, mut retry: ServerTxn, down: bool) {
        retry.respond(200, "OK").with_sdp(OFFER).await;
        self.alice.receive("ACK").await;
        scenario_harness::callflow::hangup(&mut self.dialog, &self.bob).await;
        self.fh.advance(Duration::from_secs(60)).await;
        if down {
            let (primary, survivor) = if self.primary == "b1" {
                (&mut self.b1, &self.b2)
            } else {
                (&mut self.b2, &self.b1)
            };
            reboot_and_reclaim(&mut self.fh, primary, survivor, &self.primary, &self.proxy).await;
        }
        let Waiting { fh, alice, bob, proxy, b1, b2, call_ref, .. } = self;
        let _ = fh
            .settle_terminal(async || {
                b1.memory_clean()
                    && b2.memory_clean()
                    && !b1.holds_any_trace(&call_ref).await
                    && !b2.holds_any_trace(&call_ref).await
            })
            .await;
        fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
        assert_eq!(total_cdrs_for(&[&b1, &b2], &call_ref), 1, "one CDR for the call");
        assert_call_fully_released(&[&b1, &b2], &call_ref).await;
        fh.tear_down().await;
        drop(proxy);
    }
}

/// Her ACK arrives 2.55 s after the refusal, the retry due 1 s after it: the
/// call is saved as the wait starts, then not until the ACK, whose turn sends
/// the retry and is saved.
#[tokio::test(start_paused = true)]
async fn the_ack_releases_the_retry_and_the_wait_saves_two_turns() {
    let late = Duration::from_millis(2_550);
    let t = Waiting::refused("reinvite-retry-released-by-the-ack", 1, late).await;
    let before_due = t.saved();
    t.fh.advance(Duration::from_millis(1_100)).await;
    let waiting = t.saved();
    t.fh.advance(Duration::from_millis(900)).await;
    assert!(t.retries_ms().is_empty(), "no retry leaves while her ACK is awaited");
    assert_eq!(
        (waiting - before_due, t.saved() - waiting),
        (1, 0),
        "turns saved as the wait starts, then while it lasts",
    );

    t.fh.advance(Duration::from_millis(300)).await;
    assert_eq!(t.saved() - waiting, 1, "the ACK's turn ends the wait");
    let acked = t.sent_ms(ALICE.parse().unwrap(), "ACK ", t.refused_at_ms())[0];
    let (retry, left) = t.retry().await;
    let arrived = acked + late.as_millis() as u64;
    assert!(
        (arrived..=arrived + HOPS_MS).contains(&left),
        "the retry leaves in the turn of her ACK: {left} ms, the ACK arriving at {arrived} ms",
    );
    t.ends(retry, false).await;
}

/// Her ACK never arrives inside Timer H: the retry leaves as Timer H ends the
/// wait, and no turn is saved until then.
#[tokio::test(start_paused = true)]
async fn timer_h_releases_the_retry_and_the_wait_saves_two_turns() {
    let late = Duration::from_secs(40);
    let t = Waiting::refused("reinvite-retry-released-by-timer-h", 1, late).await;
    t.fh.advance(Duration::from_millis(1_100)).await;
    let waiting = t.saved();
    t.fh.advance(Duration::from_secs(30)).await;
    assert!(t.retries_ms().is_empty(), "no retry leaves before Timer H");
    assert_eq!(t.saved() - waiting, 0, "turns saved while the wait lasts");

    t.fh.advance(Duration::from_secs(2)).await;
    assert_eq!(t.saved() - waiting, 1, "Timer H's turn ends the wait");
    let (retry, left) = t.retry().await;
    let timer_h = t.refused_at_ms() + TIMER_H_MS;
    assert!(left.abs_diff(timer_h) <= HOPS_MS, "the retry leaves at Timer H: {left}, {timer_h} ms");
    t.fh.advance(Duration::from_secs(10)).await;
    t.ends(retry, false).await;
}

/// Her ACK arrives at once, 3 s before the retry is due: it releases nothing,
/// and the retry leaves at the end of its own wait.
#[tokio::test(start_paused = true)]
async fn an_ack_before_the_retry_is_due_releases_nothing() {
    let t = Waiting::refused("reinvite-retry-ack-in-the-back-off", 3, Duration::ZERO).await;
    t.fh.advance(Duration::from_millis(2_500)).await;
    assert!(t.retries_ms().is_empty(), "no retry leaves in its own wait");
    t.fh.advance(Duration::from_secs(1)).await;
    let (retry, _) = t.retry().await;
    t.ends(retry, false).await;
}

/// The primary took her ACK before the retry was due and is lost: the
/// survivor awaits no ACK, and the retry leaves at the end of its own wait.
#[tokio::test(start_paused = true)]
async fn an_ack_the_lost_node_took_holds_no_retry_at_the_survivor() {
    let mut t = Waiting::refused("reinvite-retry-ack-at-the-lost-node", 1, Duration::ZERO).await;
    t.fh.advance(Duration::from_millis(100)).await;
    t.taken_over().await;
    t.fh.advance(Duration::from_secs(2)).await;
    let (retry, left) = t.retry().await;
    let due = t.refused_at_ms() + 1_000;
    assert!(left.abs_diff(due) <= HOPS_MS, "the retry leaves as its wait ends: {left}, {due} ms");
    t.ends(retry, true).await;
}

/// The primary is lost with the retry due and her ACK not arrived: the
/// survivor sends the refusal again, and the retry leaves in the turn of the
/// ACK it draws.
#[tokio::test(start_paused = true)]
async fn the_ack_the_survivor_draws_releases_the_retry() {
    let late = Duration::from_secs(40);
    let mut t = Waiting::refused("reinvite-retry-ack-drawn-by-the-survivor", 1, late).await;
    t.fh.advance(Duration::from_millis(1_100)).await;
    assert!(t.retries_ms().is_empty(), "no retry leaves while her ACK is awaited");
    t.taken_over().await;
    t.fh.advance(Duration::from_secs(1)).await;
    let refusals = t.sent_ms(t.proxy.addr(), "SIP/2.0 491 ", 0);
    assert!(refusals.len() > 1, "the survivor sends the refusal again: {refusals:?}");
    let (retry, left) = t.retry().await;
    let acked = *t.sent_ms(t.proxy.addr(), "ACK ", refusals[1]).last().expect("her ACK arrives");
    assert!((acked..=acked + HOPS_MS).contains(&left), "in the ACK's turn: {left}, {acked} ms");
    t.ends(retry, true).await;
}
