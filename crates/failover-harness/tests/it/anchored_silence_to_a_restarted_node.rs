//! **A relay's notice that a session is silent, told to a node that has not
//! every record back, releases nothing; told again once it has them, it
//! releases a session of no call alone.** One fault: a worker of a healthy
//! cluster restarts in place, its memory gone, its notice address the same.
//! Both workers share one relay, which holds the call's session and one of no
//! call. The notice reaches the restarted node before its bootstrap ends, or,
//! the replication cut, once it reads ready without its peer: on the bootstrap
//! hard timer, or the peer's endpoint not ready.
//! The call ends with its own BYE, which releases its session.
//!
//! ```text
//!   alice ──INVITE──▶ proxy ──▶ P ──▶ bob   (P serves, B holds the replica)
//!   P (or B) restarts in place, empty
//!   P ◀── session silent                     nothing released
//!   P ◀── its records, from B
//!   P ◀── session silent                     the unowned one released
//!   alice ──BYE──▶ P ──▶ bob                 the call's own released
//! ```

use std::time::Duration;

use failover_harness::{
    assert_call_fully_released, FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth,
};
use scenario_harness::{Agent, Dialog};

use crate::anchored_relay_support::{forwarding, ForwardingRelay, ANSWER, OFFER};
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The name of a session no worker holds a call of.
const UNOWNED: &str = "b1|unheld@192.0.2.10|tag-9#k1";

/// Longer than the pullers' bootstrap hard timer (`PullerConfig::default`).
const PAST_THE_HARD_TIMER: Duration = Duration::from_secs(12);

/// Which worker of the call restarts.
#[derive(Clone, Copy)]
enum Restarts {
    Primary,
    Backup,
}

/// An answered call beside a session of no call, on one relay.
struct Scene {
    fh: FailoverHarness,
    relay: ForwardingRelay,
    proxy: ProxySut,
    restarted: ReplicatedB2buaSut,
    other: ReplicatedB2buaSut,
    alice: Agent,
    bob: Agent,
    dialog: Dialog,
    call_ref: String,
    session: String,
}

impl Scene {
    async fn answered(name: &str, restarts: Restarts) -> Self {
        let (mut fh, relay) = forwarding(name);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let (proxy, b1, b2) = bring_up(&mut fh).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let dialog = call.ack().await;
        bob.receive("ACK").await;
        let (primary, call_ref) = placed(&fh, &b1, &b2).await;
        fh.advance(Duration::from_millis(200)).await;
        let [session] = relay.allocated().try_into().expect("the call holds one session");
        relay.hold_unowned(UNOWNED).await;
        let b1_restarts = matches!(restarts, Restarts::Primary) == (primary == "b1");
        let (restarted, other) = if b1_restarts { (b1, b2) } else { (b2, b1) };
        Self { fh, relay, proxy, restarted, other, alice, bob, dialog, call_ref, session }
    }

    /// The restarting worker's process dies and another starts at its address.
    async fn restart(&mut self) {
        let ordinal = self.restarted.ordinal().to_string();
        self.fh.mark(&ordinal, None, "crash", "its process dies");
        self.restarted.crash();
        self.fh.advance(Duration::from_millis(300)).await;
        self.fh.mark(&ordinal, None, "reboot", "restart empty, higher gen, same address");
        let addr = self.restarted.restart_in_place().await;
        self.fh.note_worker_rebound(&ordinal, addr);
        self.fh.note_restarted_in_place(addr);
        self.proxy.set_health(&ordinal, WorkerHealth::Alive);
    }

    /// Both sessions told silent to the restarted worker.
    async fn tell_both_silent(&self) {
        let notices = self.relay.notices_to(self.restarted.sip_addr());
        for session in [self.session.as_str(), UNOWNED] {
            assert_eq!(notices.silent(session.to_string()), Ok(()));
        }
        self.fh.advance(Duration::from_millis(20)).await;
    }

    /// The restarted worker has its records back: a silence told now releases
    /// the unowned session, and the call's BYE its own.
    async fn ends(mut self) {
        assert!(self.restarted.is_ready(), "the restarted worker is back");
        let served = self.restarted.serves(&self.call_ref) ^ self.other.serves(&self.call_ref);
        assert!(served, "one worker serves the call");
        self.tell_both_silent().await;
        assert_eq!(self.relay.sessions().await, 1, "the unowned session alone is released");

        scenario_harness::callflow::hangup(&mut self.dialog, &self.bob).await;
        self.fh.advance(Duration::from_millis(500)).await;
        self.fh.linger_peers(&[&self.alice, &self.bob], Duration::from_secs(3)).await;
        assert_eq!(self.relay.sessions().await, 0, "the call's end releases its session");
        assert_call_fully_released(&[&self.restarted, &self.other], &self.call_ref).await;
        self.fh.tear_down().await;
        self.relay.close().await;
        drop(self.proxy);
    }
}

/// A worker restarts in place and, where `told`, hears both silences before
/// its records are back.
async fn told_before_its_records(name: &str, restarts: Restarts, told: bool) {
    let mut scene = Scene::answered(name, restarts).await;
    scene.restart().await;
    assert!(!scene.restarted.is_ready(), "no record is back yet");
    if told {
        scene.tell_both_silent().await;
    }
    scene.fh.advance(Duration::from_secs(5)).await;
    assert_eq!(scene.relay.sessions().await, 2, "no session is released");
    scene.ends().await;
}

#[tokio::test(start_paused = true)]
async fn a_silence_told_to_a_restarted_primary_releases_nothing() {
    told_before_its_records("silence-restarted-primary", Restarts::Primary, true).await;
}

#[tokio::test(start_paused = true)]
async fn a_restarted_primary_told_no_silence_keeps_the_session() {
    told_before_its_records("no-silence-restarted-primary", Restarts::Primary, false).await;
}

#[tokio::test(start_paused = true)]
async fn a_silence_told_to_a_restarted_backup_releases_nothing() {
    told_before_its_records("silence-restarted-backup", Restarts::Backup, true).await;
}

#[tokio::test(start_paused = true)]
async fn a_restarted_backup_told_no_silence_keeps_the_session() {
    told_before_its_records("no-silence-restarted-backup", Restarts::Backup, false).await;
}

/// What lets a node read ready without its peer's records.
#[derive(Clone, Copy)]
enum ReadyBy {
    /// The bootstrap hard timer.
    TheTimer,
    /// The peer's endpoint read not ready, which holds no node's readiness.
    ThePeerNotReady,
}

/// The primary restarts cut off from its backup and reads ready without the
/// call, by `ready_by`; told both silences, it releases nothing. The cut heals
/// and the call comes back.
async fn told_ready_without_its_peer(name: &str, ready_by: ReadyBy) {
    let mut scene = Scene::answered(name, Restarts::Primary).await;
    scene.fh.partition("b1", "b2");
    scene.restart().await;
    let peer = scene.other.ordinal().to_string();
    let within = match ready_by {
        ReadyBy::TheTimer => PAST_THE_HARD_TIMER,
        ReadyBy::ThePeerNotReady => {
            scene.fh.flap_not_ready(&peer);
            Duration::from_secs(1)
        }
    };
    scene.fh.advance(within).await;
    assert!(scene.restarted.is_ready(), "the node waits for its peer no more");
    assert!(!scene.restarted.serves(&scene.call_ref), "the call is not back");
    scene.tell_both_silent().await;
    assert_eq!(scene.relay.sessions().await, 2, "no session is released");

    if matches!(ready_by, ReadyBy::ThePeerNotReady) {
        scene.fh.flap_ready(&peer);
    }
    scene.fh.heal("b1", "b2");
    scene.fh.advance(Duration::from_secs(10)).await;
    scene.ends().await;
}

#[tokio::test(start_paused = true)]
async fn a_silence_told_to_a_node_ready_by_the_hard_timer_releases_nothing() {
    told_ready_without_its_peer("silence-ready-by-the-timer", ReadyBy::TheTimer).await;
}

#[tokio::test(start_paused = true)]
async fn a_silence_told_to_a_node_ready_beside_a_peer_not_ready_releases_nothing() {
    let name = "silence-beside-a-peer-not-ready";
    told_ready_without_its_peer(name, ReadyBy::ThePeerNotReady).await;
}
