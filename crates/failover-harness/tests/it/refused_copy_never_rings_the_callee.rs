//! **A caller refused on the backup's refused connect never has her callee
//! ring behind it.** The primary's process dies before the call reaches it;
//! the caller's copies reach the backup once the proxy reads it dead, and the
//! backup answers the bare 503 on the refusal of its connect. The primary
//! restarts at its address, empty, and serves the copies the proxy sends it
//! from then on. She hears one outcome: the 503 with nobody dialled, or the
//! callee's answer.
//!
//! ```text
//!   copies of the INVITE, ms         0, 500, 1500, 3500, 7500, …
//!   read dead by the proxy at        300 · 3400
//!   read alive again                 as it restarts · 1 s later
//!
//!   it restarts behind the refusal   → the 503
//!   … ahead of the backup's connect  → the callee's answer
//!   … while the backup's router stands still 2 s, from ahead of the copy or
//!     from the refusal on            → one outcome
//!   … and takes the connect of the copy of 3500, so that the 503 falls due as
//!     the copy of 7500 reaches it    → the callee's answer
//! ```
//!
//! Beyond the failover sweep: the sweep's cells lose a worker that holds the
//! call.

use std::time::Duration;

use b2bua::repl::SyncLevel;
use b2bua_harness::Pace;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::roles::Placement;
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{Incident, WorkerHealth};
use scenario_harness::ServerTxn;
use tokio::time::Instant;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::unwritten_invite_of_a_dead_primary::{
    assert_bare, finals_to, first_invite_reaching, responses_to, TIMER_B,
};

/// Another caller's address.
const CAROL: &str = "127.0.0.1:5200";
/// When a caller's Timer A copies leave, in ms after her INVITE.
const COPIES: [u64; 6] = [500, 1_500, 3_500, 7_500, 15_500, 31_500];

/// How long the callee rings before he answers.
const RINGS: u64 = 2_000;

/// One loss, its instants in ms after the INVITE, which leaves `killed` ms
/// after the kill.
#[derive(Clone, Copy, Debug)]
struct Loss {
    killed: u64,
    read_dead: u64,
    restart: u64,
    read_alive: u64,
    /// The backup's router takes no turn from the first to the second.
    backup_still: Option<(u64, u64)>,
    /// The restarted primary has bound its sockets, and until this instant
    /// answers no replication connect and takes no turn.
    serves: Option<u64>,
    /// Another caller's INVITE left this long ahead of the caller's. Her
    /// previous hop sends three copies, then reroutes her call.
    other: Option<u64>,
}

impl Loss {
    /// The primary killed 1 ms ahead of the INVITE, and nothing else.
    fn at(read_dead: u64, restart: u64, read_alive: u64) -> Self {
        let (backup_still, serves, other) = (None, None, None);
        Self { killed: 1, read_dead, restart, read_alive, backup_still, serves, other }
    }
}

/// What the caller heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heard {
    Refused,
    Answered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    BackupStill,
    ReadDead,
    Restart,
    ReadAlive,
    BackupRuns,
    /// The restarted primary answers replication connects, then takes turns.
    Serves,
    PrimaryRuns,
    OtherCopy,
    Copy,
    /// The callee's INVITE and the caller's final are looked for.
    Look,
}

impl Loss {
    /// What happens when, in order, a look every 50 ms.
    fn events(&self) -> Vec<(u64, Event)> {
        let mut events = vec![
            (self.read_dead, Event::ReadDead),
            (self.restart, Event::Restart),
            (self.read_alive, Event::ReadAlive),
        ];
        if let Some((from, to)) = self.backup_still {
            events.extend([(from, Event::BackupStill), (to, Event::BackupRuns)]);
        }
        if let Some(at) = self.serves {
            events.extend([(at, Event::Serves), (at + 1, Event::PrimaryRuns)]);
        }
        if let Some(lead) = self.other {
            events.extend(COPIES[..3].iter().map(|at| (at - lead, Event::OtherCopy)));
        }
        events.extend(COPIES.map(|at| (at, Event::Copy)));
        let end = TIMER_B.as_millis() as u64;
        events.extend((0..end / 50).map(|n| (n * 50 + 25, Event::Look)));
        events.sort();
        events
    }

    async fn play(&self) -> Heard {
        let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
        let name = format!("refused-copy-{self:?}");
        let mut cluster = Cluster::start_at(&name, &recipe, SyncLevel::Applied).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let carol = cluster.fh.agent("carol", CAROL).await;
        cluster.fh.strike(Incident::PrimaryRestarted);
        cluster.kill_unannounced("b1");
        let sent = Instant::now() + Duration::from_millis(self.killed);

        let mut other = None;
        if let Some(lead) = self.other {
            tokio::time::sleep_until(sent - Duration::from_millis(lead)).await;
            cluster.place_next_call(&carol, "b1");
            let invite = carol.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr());
            other = Some(invite.send().await);
        }
        tokio::time::sleep_until(sent).await;
        let placement = cluster.place_next_call(&alice, "b1");
        let mut call =
            alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
        let (mut heard, mut dialog) = (None, None);
        let mut ringing: Option<(ServerTxn, u64)> = None;
        for (at, event) in self.events() {
            tokio::time::sleep_until(sent + Duration::from_millis(at)).await;
            match event {
                Event::Copy if responses_to(&cluster, &alice).is_empty() => call.retransmit().await,
                Event::OtherCopy if other.is_some() => {
                    other.as_ref().expect("her call").retransmit().await;
                }
                Event::Look if other.is_some() && !finals_to(&cluster, &carol).is_empty() => {
                    assert_bare(&other.take().expect("her call").expect(503).await);
                }
                Event::Look if heard.is_none() => {
                    if !finals_to(&cluster, &alice).is_empty() {
                        assert_bare(&call.expect(503).await);
                        heard = Some(Heard::Refused);
                    } else if let Some((uas, _)) = ringing.as_mut().filter(|(_, due)| at >= *due) {
                        uas.respond(200, "OK").with_sdp(ANSWER).await;
                        call.expect(200).await;
                        dialog = Some(call.ack().await);
                        bob.receive("ACK").await;
                        heard = Some(Heard::Answered);
                    } else if ringing.is_none()
                        && first_invite_reaching(&cluster, bob.addr()).is_some()
                    {
                        let mut uas = bob.receive("INVITE").await;
                        uas.respond(180, "Ringing").await;
                        call.expect(180).await;
                        ringing = Some((uas, at + RINGS));
                    }
                }
                Event::Copy | Event::OtherCopy | Event::Look => {}
                fault => self.strike(fault, &mut cluster, &placement).await,
            }
            if heard.is_some() && at > self.read_alive.max(self.restart) + 1_000 {
                break;
            }
        }

        let heard = heard.unwrap_or_else(|| panic!("{self:?}: no final before Timer B"));
        if let Some(mut dialog) = dialog {
            scenario_harness::callflow::hangup(&mut dialog, &bob).await;
        }
        cluster.fh.linger_peers(&[&alice, &bob, &carol], Duration::from_secs(5)).await;
        let finals = finals_to(&cluster, &alice);
        let one_outcome = finals.iter().all(|(status, _)| *status == finals[0].0);
        assert!(one_outcome, "{self:?}: {finals:?}");
        let rang = first_invite_reaching(&cluster, bob.addr()).is_some();
        assert_eq!(rang, heard == Heard::Answered, "{self:?}: who rang, {finals:?}");
        cluster.fh.assert_sip_rfc_clean(&name);
        cluster.fh.tear_down().await;
        heard
    }

    async fn strike(&self, fault: Event, cluster: &mut Cluster, placement: &Placement) {
        let pace = cluster.fh.turn_points().router_pace().clone();
        let (primary, backup) = (placement.primary.as_str(), placement.backup.as_str());
        match fault {
            Event::BackupStill => pace.set(backup, Pace::Frozen),
            Event::BackupRuns => pace.set(backup, Pace::Free),
            Event::ReadDead => cluster.proxy.set_health(primary, WorkerHealth::Dead),
            Event::ReadAlive => cluster.proxy.set_health(primary, WorkerHealth::Alive),
            Event::Restart if self.serves.is_some() => {
                pace.set(primary, Pace::Frozen);
                cluster.restart_in_place(primary).await;
                cluster.fh.stall(primary, backup);
                cluster.fh.stall(backup, primary);
            }
            Event::Restart => cluster.restart_in_place(primary).await,
            Event::Serves => cluster.fh.heal(primary, backup),
            Event::PrimaryRuns => pace.set(primary, Pace::Free),
            Event::Copy | Event::OtherCopy | Event::Look => unreachable!("the play's own"),
        }
    }
}

/// How long after its restart the proxy reads the primary alive: a probe
/// answered at once, or one probe interval.
const READ_ALIVE_AFTER: [u64; 2] = [0, 1_000];

/// What the caller hears with the primary restarting at each of `restarts`,
/// read alive at once and a probe interval later, the proxy's verdict falling
/// at `read_dead`.
fn heard(read_dead: u64, restarts: &[u64], backup_still: Option<(u64, u64)>) -> Vec<Heard> {
    let read_alive = READ_ALIVE_AFTER.map(|after| restarts.iter().map(move |at| (*at, after)));
    let plays = read_alive.into_iter().flatten().map(|(restart, after)| {
        let read_alive = restart.max(read_dead) + after;
        heard_in(Loss { backup_still, ..Loss::at(read_dead, restart, read_alive) })
    });
    plays.collect()
}

/// What the caller hears in `loss`, played on a clock of its own.
fn heard_in(loss: Loss) -> Heard {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().start_paused(true).build().expect("a runtime");
    runtime.block_on(loss.play())
}

#[test]
fn a_primary_restarted_behind_the_refusal_rings_nobody() {
    for (read_dead, restarts) in [
        (300, &[503, 504, 600, 1_000, 1_499, 2_000, 3_000, 5_000][..]),
        (3_400, &[3_503, 3_504, 3_600, 4_000, 5_000]),
    ] {
        let heard = heard(read_dead, restarts, None);
        assert!(heard.iter().all(|h| *h == Heard::Refused), "{read_dead}: {heard:?}");
    }
}

#[test]
fn a_primary_restarted_ahead_of_the_connect_serves_the_call() {
    let heard = heard(300, &[0, 200, 499, 500, 501, 502], None);
    assert!(heard.iter().all(|h| *h == Heard::Answered), "{heard:?}");
}

/// The backup's router stands still from ahead of its first copy, and from
/// the refusal on.
#[test]
fn a_backup_slow_to_judge_the_copy_leaves_one_outcome() {
    let across = heard(300, &[200, 500, 600, 1_400, 2_399, 2_500, 3_000], Some((400, 2_400)));
    assert!(across.contains(&Heard::Refused) && across.contains(&Heard::Answered), "{across:?}");
    let behind = heard(300, &[504, 1_000, 1_400, 2_000], Some((503, 2_400)));
    assert!(behind.iter().all(|h| *h == Heard::Refused), "{behind:?}");
}

/// The primary already reads dead on another caller's copy. The caller's own
/// waits in the still router's queue while the backup's next connect, a backoff
/// after the last one, is refused at 832 ms; the primary is back and serves her
/// copy of 1.5 s before that router judges the one it holds.
#[test]
fn a_refusal_judged_once_the_primary_is_back_refuses_nobody() {
    for (restart, until) in [(900, 1_600), (1_300, 1_600), (900, 2_050)] {
        let loss = Loss {
            killed: 100,
            backup_still: Some((500, until)),
            other: Some(70),
            ..Loss::at(400, restart, 1_400)
        };
        assert_eq!(heard_in(loss), Heard::Answered, "{loss:?}");
    }
}

/// The restarted primary takes the connect made for the copy of 3.5 s, and
/// the copy of 7.5 s reaches it as the start bound of the first one ends.
#[test]
fn a_primary_back_as_the_start_bound_ends_serves_the_call() {
    for (restart, read_alive) in [(3_200, 4_400), (3_450, 5_000)] {
        let loss = Loss::at(3_400, restart, read_alive);
        assert_eq!(heard_in(loss), Heard::Answered, "{loss:?}");
    }
}

/// The same, the backup having heard the restarted primary on another
/// caller's copy, ahead of this caller's.
#[test]
fn a_primary_heard_back_ahead_of_the_copy_serves_the_call() {
    let loss = Loss { killed: 200, other: Some(60), ..Loss::at(3_400, 3_350, 4_400) };
    assert_eq!(heard_in(loss), Heard::Answered, "{loss:?}");
}

/// The restarted primary's SIP socket holds the copy of 1.5 s while it starts;
/// the backup hears the new process ahead of its first write.
#[test]
fn a_primary_slow_to_serve_the_copy_its_socket_holds_serves_the_call() {
    for serves in [3_550, 5_000] {
        let loss = Loss { serves: Some(serves), ..Loss::at(3_400, 1_400, 6_000) };
        assert_eq!(heard_in(loss), Heard::Answered, "{loss:?}");
    }
}

/// Another caller's copy drew a refusal 68 ms ahead of this caller's copy, and
/// the primary restarted in between.
#[test]
fn a_refusal_from_before_the_copy_refuses_nobody() {
    let loss = Loss { killed: 100, other: Some(70), ..Loss::at(400, 450, 1_400) };
    assert_eq!(heard_in(loss), Heard::Answered, "{loss:?}");
}
