//! **A takeover copy's own keepalive never costs the caller her final.** The
//! primary records a request of an answered call and dies before it sends it.
//! The backup takes the call over and sends the request, under the primary's
//! Via, so the callee's final reaches the backup (RFC 3261 §18.2.2). The
//! keepalive OPTIONS of the call falls due there, and the primary restarts at
//! its address while the callee leaves it unanswered: the caller holds the
//! callee's final within one retransmission of her request, and the call goes
//! on.
//!
//! ```text
//!   alice ─REQ─▶ P writes it · S applies it · P dies
//!   S takes the call over ─REQ─▶ bob · S ─OPTIONS─▶ bob · neither answered
//!   P is back at its address and reclaims the call
//!   bob ─200 (REQ)─▶ proxy ─▶ S · alice holds the 200
//!   past Timer F of P's REQ: no BYE · alice hangs up, one CDR
//! ```
//!
//! Timing axes: the kill at the instant the backup applied the request's
//! write, [`BEFORE_THE_KEEPALIVE`] ahead of the call's first keepalive; the
//! primary restarted once the callee holds the OPTIONS; the callee's final to
//! the request [`BOB_ANSWERS_AFTER`] the primary is back; his 200 to the
//! OPTIONS right behind that final, or as soon as the primary is back. In
//! [`an_info_beside_a_keepalive_due_in_the_reclaim`] the backup also relayed a
//! MESSAGE before the restart, and the keepalive falls due
//! [`AFTER_THE_RESTART`], each replication link [`LINK`] long: past the
//! primary's read of the copy, before its write of the call reaches the
//! backup. Its own endpoint reads ready once it is up.
//!
//! Beyond the failover sweep: a restart at the same address with the copy's
//! own OPTIONS open beside the caller's request.

use std::sync::Arc;
use std::time::Duration;

use call::TimerType;
use failover_harness::{Incident, WorkerHealth};
use scenario_harness::{Dialog, Inbound, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::{SipRequest, SipResponse};
use tokio::time::Instant;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::request_settled_by_the_copy::{routed_to_bob, Fault, Scene};

/// The keepalive period in these cells, the shortest a configuration takes.
const KEEPALIVE: Duration = Duration::from_secs(120);
/// How far ahead of the call's first keepalive the caller sends her request.
const BEFORE_THE_KEEPALIVE: Duration = Duration::from_secs(5);
/// From the primary's return to the callee's final to the request.
const BOB_ANSWERS_AFTER: Duration = Duration::from_secs(3);
/// When an unanswered request goes again, from its first copy (RFC 3261
/// §17.1.2.2), and an unacknowledged 2xx from its own (§13.3.1.4).
const RUNGS_MS: [u64; 6] = [500, 1_500, 3_500, 7_500, 11_500, 15_500];
/// T2, the longest a peer waits before it repeats itself, and the round trip
/// of what it repeats.
const ONE_RETRANSMISSION: Duration = Duration::from_millis(4_500);
/// How often the parties read their sockets.
const STEP: Duration = Duration::from_millis(200);
/// How often they read them while the primary reclaims the call.
const FINE: Duration = Duration::from_millis(5);
/// One way of the replication between the two owners, inside the bound of one
/// round trip (`docs/guide/ha.md`, R1).
const LINK: Duration = Duration::from_millis(20);
/// From the primary's restart to the call's keepalive.
const AFTER_THE_RESTART: Duration = Duration::from_millis(45);

/// When the callee answers the keepalive OPTIONS he holds.
#[derive(Clone, Copy, PartialEq)]
enum OptionsAnswered {
    /// Right behind his final to the caller's request.
    WithTheRequest,
    /// As soon as the primary is back, ahead of that final.
    OnThePrimarysReturn,
}

/// What a party sends again until it is answered.
struct Repeats {
    since: Instant,
    rungs: std::slice::Iter<'static, u64>,
}

impl Repeats {
    fn from_now() -> Self {
        Self { since: Instant::now(), rungs: RUNGS_MS.iter() }
    }

    /// Whether a rung fell due since the last read.
    fn due(&mut self) -> bool {
        let elapsed = self.since.elapsed().as_millis() as u64;
        self.rungs.clone().next().is_some_and(|at| elapsed >= *at) && self.rungs.next().is_some()
    }
}

/// The caller's request in flight and the two parties playing it: she repeats
/// it until a response stops her, he holds it and the first OPTIONS he gets.
struct Exchange {
    s: Scene,
    dialog: Dialog,
    method: InDialogMethod,
    request_repeats: Option<Repeats>,
    final_status: Option<u16>,
    at_bob: Option<ServerTxn>,
    options_at_bob: Option<ServerTxn>,
    ok_repeats: Option<Repeats>,
    acked: bool,
}

impl Exchange {
    /// The caller's request sent now.
    async fn open(s: Scene, mut dialog: Dialog, method: InDialogMethod) -> Self {
        let offer = (method == InDialogMethod::Invite).then_some(OFFER);
        dialog.request(method, offer).await;
        Self {
            s,
            dialog,
            method,
            request_repeats: Some(Repeats::from_now()),
            final_status: None,
            at_bob: None,
            options_at_bob: None,
            ok_repeats: None,
            acked: false,
        }
    }

    fn is_invite(&self) -> bool {
        self.method == InDialogMethod::Invite
    }

    /// Run until `done`, within `bound`; whether it was reached.
    async fn until(&mut self, bound: Duration, done: impl Fn(&Self) -> bool) -> bool {
        let start = Instant::now();
        while !done(self) && start.elapsed() < bound {
            self.s.cluster.fh.advance(STEP).await;
            self.parties_play().await;
        }
        done(self)
    }

    /// Run for `span`, or until `done`, the parties reading every [`FINE`].
    async fn finely(&mut self, span: Duration, done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + span;
        while !done(self) && Instant::now() < end {
            tokio::time::sleep(FINE.min(end - Instant::now())).await;
            self.parties_play().await;
        }
    }

    async fn parties_play(&mut self) {
        self.alice_reads().await;
        self.bob_reads().await;
        self.repeats().await;
    }

    /// The caller's MESSAGE, relayed and answered through the copy: a write
    /// of the backup the primary reads at its return.
    async fn the_copy_relays_a_message(&mut self) {
        let beside = &[self.method.as_str(), "OPTIONS"];
        let mut message = self.dialog.request(InDialogMethod::Message, None).await;
        self.s.bob.receive_tolerating("MESSAGE", beside).await.respond(200, "OK").await;
        message.expect_tolerating(200, beside).await;
    }

    /// From now to the keepalive the backup's copy of the call has armed.
    fn to_the_keepalive(&self) -> Duration {
        let copy = self.s.cluster.node(&self.s.placement.backup).live_call(self.s.call_ref());
        let timers = copy.expect("the backup serves the call").timers;
        let keepalive = timers.iter().find(|t| *t.timer_type() == TimerType::Keepalive);
        let due = keepalive.expect("the copy's keepalive is armed").fire_at;
        Duration::from_millis((due - self.s.cluster.fh.clock().now_ms()) as u64)
    }

    /// Neither owner read the other's last write: the primary's reclaim of the
    /// call, the copy's keepalive.
    fn assert_writes_cross(&self) {
        let version = |ordinal: &str| {
            let held = self.s.cluster.node(ordinal).live_topology(self.s.call_ref());
            held.expect("both owners hold the call").vector()
        };
        let (primary, copy) =
            (version(&self.s.placement.primary), version(&self.s.placement.backup));
        assert!(primary.0 > copy.0 && primary.1 < copy.1, "{primary:?} crosses {copy:?}");
    }

    async fn alice_reads(&mut self) {
        while let Some(inbound) = self.s.alice.take_queued_inbound().await {
            match inbound {
                Inbound::Request(mut txn) => match txn.request().method().as_str() {
                    "OPTIONS" => txn.respond(200, "OK").await,
                    other => panic!("the cluster sent alice a {other}"),
                },
                Inbound::Response(r) => self.alice_takes(&r).await,
            }
        }
    }

    /// A provisional stops the caller's re-INVITE alone (RFC 3261 §17.1.1.2),
    /// a final stops any request; a 2xx to the re-INVITE is ACKed.
    async fn alice_takes(&mut self, r: &SipResponse) {
        if r.cseq().method().as_str() != self.method.as_str() {
            return;
        }
        if r.status() >= 200 || self.is_invite() {
            self.request_repeats = None;
        }
        if r.status() >= 200 && self.final_status.is_none() {
            self.final_status = Some(r.status());
            if self.is_invite() {
                self.dialog.ack(None).await;
            }
        }
    }

    async fn bob_reads(&mut self) {
        while let Some(inbound) = self.s.bob.take_queued_inbound().await {
            let Inbound::Request(mut txn) = inbound else { continue };
            match txn.request().method().as_str() {
                "OPTIONS" if self.options_at_bob.is_none() => self.options_at_bob = Some(*txn),
                "OPTIONS" => txn.respond(200, "OK").await,
                "ACK" => self.acked |= self.acks_bobs_final(txn.request()),
                m if m == self.method.as_str() => {
                    self.at_bob.get_or_insert(*txn);
                }
                other => panic!("the cluster sent bob a {other}"),
            }
        }
    }

    /// Whether `ack` names the request the callee holds, not the call's
    /// earlier INVITE.
    fn acks_bobs_final(&self, ack: &SipRequest) -> bool {
        self.at_bob.as_ref().is_some_and(|t| t.request().cseq().seq() == ack.cseq().seq())
    }

    async fn repeats(&mut self) {
        if self.request_repeats.as_mut().is_some_and(Repeats::due) {
            self.s.caller_repeats(self.method).await;
        }
        if !self.acked && self.ok_repeats.as_mut().is_some_and(Repeats::due) {
            self.bob_accepts().await;
        }
    }

    /// The callee's 200 to the request he holds.
    async fn bob_accepts(&mut self) {
        let answers = self.is_invite();
        let ok = self.at_bob.as_mut().expect("bob holds the request").respond(200, "OK");
        if answers {
            ok.with_sdp(ANSWER).await;
        } else {
            ok.await;
        }
    }

    /// [`bob_accepts`](Self::bob_accepts), a 2xx to a re-INVITE repeated until
    /// its ACK.
    async fn bob_answers(&mut self) {
        self.bob_accepts().await;
        self.ok_repeats = self.is_invite().then(Repeats::from_now);
    }

    async fn bob_answers_the_options(&mut self) {
        self.options_at_bob.as_mut().expect("bob holds the OPTIONS").respond(200, "OK").await;
    }
}

/// The caller's `method` in flight on an answered call, sent to the callee by
/// the copy its backup took over.
async fn taken_over(name: &str, method: InDialogMethod) -> Exchange {
    let mut recipe = routed_to_bob();
    recipe.tune = Arc::new(|c| c.keepalive_interval_sec = KEEPALIVE.as_secs() as i64);
    let (s, dialog) = Scene::answered(name, &recipe).await;
    s.cluster.fh.advance(KEEPALIVE - BEFORE_THE_KEEPALIVE).await;

    let reached = s.next_relay();
    let mut x = Exchange::open(s, dialog, method).await;
    let held = reached.await;
    x.s.cluster.fh.strike(Incident::PrimaryKilled);
    x.s.cluster.kill(&x.s.placement.primary, &x.s.placement.backup);
    held.release();
    let at_bob = x.until(BEFORE_THE_KEEPALIVE / 2, |x| x.at_bob.is_some()).await;
    assert!(at_bob, "the backup sends the {method:?}");
    x
}

/// The primary is back beside the copy's open keepalive: the callee answers
/// the request and, `when`, the OPTIONS; the caller has her final and the call
/// goes on to her BYE.
async fn answered_once_back(mut x: Exchange, when: OptionsAnswered) {
    if when == OptionsAnswered::OnThePrimarysReturn {
        x.bob_answers_the_options().await;
    }
    x.until(BOB_ANSWERS_AFTER, |_| false).await;
    assert_eq!(x.final_status, None, "bob answered nothing yet");
    x.bob_answers().await;
    if when == OptionsAnswered::WithTheRequest {
        x.bob_answers_the_options().await;
    }

    x.until(ONE_RETRANSMISSION, |x| x.final_status.is_some()).await;
    assert_eq!(
        x.final_status,
        Some(200),
        "alice's final to her {:?}, one retransmission after bob's",
        x.method
    );
    if x.is_invite() {
        let acked = x.until(ONE_RETRANSMISSION, |x| x.acked).await;
        assert!(acked, "bob's 200 to the re-INVITE is ACKed");
    }
    x.s.goes_on().await;
    x.s.ends(x.dialog).await;
}

async fn answered_beside_a_keepalive(name: &str, method: InDialogMethod, when: OptionsAnswered) {
    let mut x = taken_over(name, method).await;
    let options = x.until(BEFORE_THE_KEEPALIVE * 2, |x| x.options_at_bob.is_some()).await;
    assert!(options, "the backup's keepalive falls due beside the {method:?}");

    x.s.primary_back(Fault::RestartInPlace).await;
    answered_once_back(x, when).await;
}

macro_rules! cell {
    ($name:ident, $method:ident, $when:ident) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            let (method, when) = (InDialogMethod::$method, OptionsAnswered::$when);
            answered_beside_a_keepalive(stringify!($name), method, when).await;
        }
    };
}

cell!(an_info_answered_beside_an_open_keepalive, Info, WithTheRequest);
cell!(an_update_answered_beside_an_open_keepalive, Update, WithTheRequest);
cell!(a_reinvite_answered_beside_an_open_keepalive, Invite, WithTheRequest);
cell!(an_info_answered_after_the_keepalive, Info, OnThePrimarysReturn);

/// The keepalive falls due at the copy between the primary's read of it and
/// the arrival of the primary's write of the call, which the copy's write
/// crosses.
#[tokio::test(start_paused = true)]
async fn an_info_beside_a_keepalive_due_in_the_reclaim() {
    let name = "an_info_beside_a_keepalive_due_in_the_reclaim";
    let mut x = taken_over(name, InDialogMethod::Info).await;
    x.the_copy_relays_a_message().await;
    x.finely(x.to_the_keepalive() - AFTER_THE_RESTART, |_| false).await;
    assert!(x.options_at_bob.is_none(), "the keepalive is still to come");

    let primary = x.s.placement.primary.clone();
    x.s.cluster.fh.flap_not_ready(&primary);
    x.s.primary_restarts().await;
    x.s.links_take(LINK);
    x.finely(AFTER_THE_RESTART * 2, |x| x.options_at_bob.is_some()).await;
    x.assert_writes_cross();

    x.finely(BOB_ANSWERS_AFTER, |x| x.s.cluster.node(&primary).is_ready()).await;
    x.s.cluster.proxy.set_health(&primary, WorkerHealth::Alive);
    x.s.cluster.fh.flap_ready(&primary);
    x.s.primary_serves_again().await;
    answered_once_back(x, OptionsAnswered::WithTheRequest).await;
}
