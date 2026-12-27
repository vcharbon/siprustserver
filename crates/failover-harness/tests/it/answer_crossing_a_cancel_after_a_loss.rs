//! **A callee whose 200 crosses the CANCEL is ended by the BYE he would take
//! with no loss.** The caller gives up, or this stack does at no answer, and
//! the worker that sent the CANCEL is lost while the callee's 200 is on its
//! way. The worker that takes the 200 ACKs it and ends his dialog (RFC 3261
//! §9.1, §13.2.2.4): the BYE numbers above every request sent on that dialog
//! (§12.2.1.1), so he takes it, and carries the lines of the uncut one, the
//! CANCEL's `Reason` or this stack's own among them (RFC 3326 §2).
//!
//! ```text
//!   alice ─INVITE─▶ b1 ─INVITE─▶ bob ─180─▶ · an INFO, or a PRACK, on his dialog
//!   bob ─200 INVITE─▶ (on its way) · alice ─CANCEL─▶ b1 ─CANCEL─▶ bob
//!                ✗ b1 is lost
//!   the 200 ─▶ b1 restarted, or b2 ─ACK, BYE─▶ bob ─200─▶
//! ```
//!
//! The timing axes: the loss [`WRITTEN`] after the CANCEL, its turn
//! replicated and left; the 200 [`ON_ITS_WAY`] long, behind the restarted
//! worker's readiness, or behind the proxy's dead verdict, the backup told of
//! the departure or not. One worker is lost, the sync level is `applied`, and no
//! verdict here depends on in-order draining.
//!
//! Beyond the failover sweep: a 200 that crosses the CANCEL, and the lines of
//! the BYE that ends it.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{HeaderUpdate, NewCallResponse, ScriptedDecisionEngine};
use b2bua::repl::SyncLevel;
use call::features::StatedHeaders;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, WorkerHealth};
use scenario_harness::{Agent, ClientInvite, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipRequest;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

const PRIMARY: &str = "b1";
/// The CANCEL's turn is replicated, and its messages left, this long after it.
const WRITTEN: Duration = Duration::from_millis(300);
/// How long the callee's 200 is on its way.
const ON_ITS_WAY: Duration = Duration::from_secs(4);
/// The route's no-answer time.
const NO_ANSWER: Duration = Duration::from_secs(20);

/// The deployment's own cause.
const OWN_CAUSE: &str = "Q.850;cause=16;text=\"own\"";
/// The cause the caller's CANCEL states.
const HER_CAUSE: &str = "Q.850;cause=31;text=\"hers\"";
/// The header the route states on every message.
const STATED: (&str, &str) = ("X-Stage", "any");

/// The To-tags of the forks of the callee's INVITE.
const FIRST_FORK: &str = "bobfork1";
const SECOND_FORK: &str = "bobfork2";
const SILENT_FORK: &str = "bobfork3";

/// What takes the callee's 200.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Next {
    /// The worker that dialled him, never lost.
    Uncut,
    /// That worker, restarted at its address.
    Restarted,
    /// Its backup, the proxy reading that worker dead.
    Backup,
    /// Its backup, told besides that the worker left.
    BackupOfTheDeparted,
}

/// What this stack sent on the callee's early dialog before the loss.
#[derive(Clone, Copy, PartialEq)]
enum Early {
    Nothing,
    /// The caller's INFO, relayed.
    Info,
    /// This stack's PRACK of a reliable 183 that crossed the CANCEL too (RFC
    /// 3262 §4), in the last turn before the loss.
    Prack,
}

/// Who gives up on the callee.
#[derive(Clone, Copy, PartialEq)]
enum GivenUpBy {
    /// The caller, her CANCEL stating this `Reason`.
    Caller(Option<&'static str>),
    /// This stack, at [`NO_ANSWER`].
    NoAnswer,
}

/// One call given up on.
#[derive(Clone, Copy)]
struct GivenUp {
    /// The forks that ring, in order; the caller's INFO goes to the first.
    ringing: &'static [&'static str],
    /// The fork that answers.
    answers: &'static str,
    early: Early,
    by: GivenUpBy,
}

impl Default for GivenUp {
    fn default() -> Self {
        Self {
            ringing: &[FIRST_FORK],
            answers: FIRST_FORK,
            early: Early::Nothing,
            by: GivenUpBy::Caller(None),
        }
    }
}

struct Scene {
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
}

impl Scene {
    /// Every call routed to bob, given up on at [`NO_ANSWER`], the route
    /// stating [`STATED`] and the deployment [`OWN_CAUSE`].
    async fn start(name: &str) -> Self {
        let mut recipe = ClusterRecipe::deciding(|_| {
            Arc::new(
                ScriptedDecisionEngine::builder()
                    .fallback(|_| {
                        let mut route = route_to("127.0.0.1", 5070);
                        route.no_answer_ms = Some(NO_ANSWER.as_millis() as i64);
                        let (header, line) = STATED;
                        route.features.stated_headers = Some(StatedHeaders {
                            every_message: [(header.to_string(), HeaderUpdate::line(line))].into(),
                            ..StatedHeaders::default()
                        });
                        NewCallResponse::Route(route)
                    })
                    .build(),
            )
        });
        recipe.tune = Arc::new(|config| config.own_release_reason = Some(OWN_CAUSE.into()));
        let cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        Self { cluster, alice, bob }
    }

    /// Alice's call, placed on [`PRIMARY`], ringing bob under each fork, an INFO of hers answered
    /// where `given_up` has one, replicated.
    async fn early(&self, given_up: &GivenUp) -> (ClientInvite, ServerTxn) {
        self.cluster.place_next_call(&self.alice, PRIMARY);
        let invite =
            self.alice.invite(&self.bob).with_sdp(OFFER).with_header("Supported", "100rel");
        let mut call = invite.through(self.cluster.proxy.addr()).send().await;
        let mut uas = self.bob.receive("INVITE").await;
        for fork in given_up.ringing {
            uas.respond(180, "Ringing").with_to_tag(fork).await;
            call.expect(180).await;
        }
        if given_up.early == Early::Info {
            let mut info = call.send_request(InDialogMethod::Info).send().await;
            let mut at_bob = self.bob.receive("INFO").await;
            assert_eq!(at_bob.request().to().tag(), given_up.ringing.first().copied());
            at_bob.respond(200, "OK").await;
            info.expect(200).await;
        }
        self.cluster.fh.advance(WRITTEN).await;
        (call, uas)
    }

    /// Bob answers as he is given up on, his 200 on its way: he takes the CANCEL
    /// behind it.
    async fn crossed(&mut self, given_up: &GivenUp, call: &mut ClientInvite, uas: &mut ServerTxn) {
        if given_up.by == GivenUpBy::NoAnswer {
            self.cluster.fh.advance(NO_ANSWER - 2 * WRITTEN).await;
        }
        if given_up.early == Early::Prack {
            self.cluster.fh.slow_signalling("bob", self.bob.addr(), WRITTEN);
            let progress = uas.respond(183, "Session Progress").with_to_tag(given_up.answers);
            progress.with_header("Require", "100rel").with_header("RSeq", "1").await;
        }
        self.cluster.fh.slow_signalling("bob", self.bob.addr(), ON_ITS_WAY);
        uas.respond(200, "OK").with_to_tag(given_up.answers).with_sdp(ANSWER).await;
        if let GivenUpBy::Caller(reason) = given_up.by {
            let lines: Vec<_> = reason.iter().map(|line| ("Reason", *line)).collect();
            call.cancel_stating(&lines).await.expect(200).await;
            call.expect(487).await;
        }
        self.bob.receive("CANCEL").await.respond(200, "OK").await;
        if given_up.early == Early::Prack {
            self.bob.receive("PRACK").await.respond(200, "OK").await;
        }
        self.cluster.fh.advance(WRITTEN).await;
    }

    /// The worker that gave up on bob is lost, and `next` is there for his 200.
    async fn lost_to(&mut self, next: Next) {
        match next {
            Next::Uncut => {}
            Next::Restarted => {
                self.cluster.kill_unannounced(PRIMARY);
                self.cluster.restart_in_place(PRIMARY).await;
                let node = self.cluster.node(PRIMARY);
                let step = Duration::from_millis(50);
                let ready =
                    self.cluster.fh.pump_until(step, ON_ITS_WAY / 2, async || node.is_ready());
                assert!(ready.await, "the restarted worker is ready ahead of the 200");
            }
            Next::BackupOfTheDeparted => self.cluster.kill(PRIMARY, "b2"),
            Next::Backup => {
                self.cluster.kill_unannounced(PRIMARY);
                self.cluster.proxy.set_health(PRIMARY, WorkerHealth::Dead);
            }
        }
    }

    /// The call is over on both workers with one CDR, the lost one, where its
    /// backup awaits it, back first.
    async fn ends(mut self, name: &str, next: Next) {
        self.cluster.fh.restore_signalling("bob", self.bob.addr());
        if next == Next::Backup {
            self.cluster.restart_in_place(PRIMARY).await;
            self.cluster.fh.advance(Duration::from_secs(5)).await;
            self.cluster.proxy.set_health(PRIMARY, WorkerHealth::Alive);
        }
        let cluster = &self.cluster;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
        assert!(clear, "{name}: the cluster forgets the call");
        cluster.fh.linger_peers(&[&self.alice, &self.bob], Duration::from_secs(3)).await;
        assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
        cluster.fh.assert_sip_rfc_clean(name);
        self.cluster.fh.tear_down().await;
    }
}

/// The BYE that ends bob's dialog, his 200 taken by `next`: he is ACKed first,
/// and answers it 200.
async fn ended(name: &str, given_up: GivenUp, next: Next) -> SipRequest {
    let name = format!("{name}-{next:?}").to_lowercase();
    let mut s = Scene::start(&name).await;
    let (mut call, mut uas) = s.early(&given_up).await;
    s.crossed(&given_up, &mut call, &mut uas).await;
    s.lost_to(next).await;
    s.cluster.fh.advance(ON_ITS_WAY).await;

    let ack = s.bob.receive("ACK").await;
    assert_eq!(ack.request().to().tag(), Some(given_up.answers), "{name}: his 200 is ACKed");
    let mut bye = s.bob.receive("BYE").await;
    assert_eq!(bye.request().to().tag(), Some(given_up.answers), "{name}: his dialog ends");
    let ended = bye.request().clone();
    bye.respond(200, "OK").await;
    if given_up.by == GivenUpBy::NoAnswer {
        call.expect(480).await;
    }
    s.ends(&name, next).await;
    ended
}

fn lines(req: &SipRequest, name: &str) -> Vec<String> {
    req.raw_text(HeaderName::from(name)).map(|line| line.as_str().to_string()).collect()
}

/// What `bye` says beside the identity of its call and its hop.
fn said(bye: &SipRequest) -> Vec<String> {
    let of_this_run = ["Via", "From", "Call-ID"];
    let headers = bye.headers().iter().filter(|h| !of_this_run.contains(&h.name.as_str()));
    let mut said: Vec<_> = headers.map(|h| format!("{}: {}", h.name, h.value)).collect();
    said.push(bye.request_uri().to_string());
    said.sort();
    said
}

/// The call `given_up` on, taken by `next`: the BYE numbered `cseq`, stating
/// `reason`, says what it says with no loss.
async fn ended_as_uncut(name: &str, given_up: GivenUp, next: Next, (cseq, reason): (u32, &str)) {
    let uncut = ended(name, given_up, Next::Uncut).await;
    let cut = ended(name, given_up, next).await;
    for (bye, whose) in [(&uncut, "no loss"), (&cut, "a loss")] {
        assert_eq!(bye.cseq().seq(), cseq, "{name}: the BYE's CSeq with {whose}");
        assert_eq!(lines(bye, "Reason"), [reason], "{name}: the BYE's Reason with {whose}");
        assert_eq!(lines(bye, STATED.0), [STATED.1], "{name}: the route's header with {whose}");
    }
    assert_eq!(said(&cut), said(&uncut), "{name}");
}

const INFORMED: GivenUp = GivenUp {
    ringing: &[FIRST_FORK],
    answers: FIRST_FORK,
    early: Early::Info,
    by: GivenUpBy::Caller(Some(HER_CAUSE)),
};

#[tokio::test(start_paused = true)]
async fn after_an_info_a_restart_numbers_the_bye_above_it() {
    ended_as_uncut("crossing-info", INFORMED, Next::Restarted, (3, HER_CAUSE)).await;
}

#[tokio::test(start_paused = true)]
async fn after_an_info_the_backup_numbers_the_bye_above_it() {
    ended_as_uncut("crossing-info", INFORMED, Next::Backup, (3, HER_CAUSE)).await;
}

#[tokio::test(start_paused = true)]
async fn after_an_info_the_backup_of_a_departed_worker_numbers_the_bye_above_it() {
    let expected = (3, HER_CAUSE);
    ended_as_uncut("crossing-info", INFORMED, Next::BackupOfTheDeparted, expected).await;
}

/// The PRACK's turn writes last before the loss.
#[tokio::test(start_paused = true)]
async fn after_a_prack_of_this_stacks_a_restart_numbers_the_bye_above_it() {
    let given_up = GivenUp { early: Early::Prack, ..INFORMED };
    ended_as_uncut("crossing-prack", given_up, Next::Restarted, (3, HER_CAUSE)).await;
}

#[tokio::test(start_paused = true)]
async fn after_a_restart_the_bye_states_the_cancels_reason() {
    let given_up = GivenUp { by: GivenUpBy::Caller(Some(HER_CAUSE)), ..GivenUp::default() };
    ended_as_uncut("crossing-reason", given_up, Next::Restarted, (2, HER_CAUSE)).await;
}

/// The caller's CANCEL states none.
#[tokio::test(start_paused = true)]
async fn after_a_restart_the_bye_states_the_own_cause_where_the_cancel_states_none() {
    ended_as_uncut("crossing-bare", GivenUp::default(), Next::Restarted, (2, OWN_CAUSE)).await;
}

#[tokio::test(start_paused = true)]
async fn after_this_stacks_own_cancel_a_restart_ends_him_under_the_own_cause() {
    let given_up = GivenUp { by: GivenUpBy::NoAnswer, ..GivenUp::default() };
    ended_as_uncut("crossing-no-answer", given_up, Next::Restarted, (2, OWN_CAUSE)).await;
}

/// The INFO went to the first fork; the second answers, on a dialog that saw
/// the INVITE alone.
#[tokio::test(start_paused = true)]
async fn after_a_restart_each_fork_keeps_its_own_sequence() {
    let given_up =
        GivenUp { ringing: &[FIRST_FORK, SECOND_FORK], answers: SECOND_FORK, ..INFORMED };
    ended_as_uncut("crossing-fork", given_up, Next::Restarted, (2, HER_CAUSE)).await;
}

/// The fork that answers never rang: no dialog of it is on record.
#[tokio::test(start_paused = true)]
async fn after_a_restart_a_fork_that_never_rang_is_numbered_from_the_invite() {
    let given_up = GivenUp { answers: SILENT_FORK, ..INFORMED };
    ended_as_uncut("crossing-silent-fork", given_up, Next::Restarted, (2, HER_CAUSE)).await;
}
