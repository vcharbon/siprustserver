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
use tokio::time::Instant;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::unwritten_invite_of_a_dead_primary::{
    assert_bare, finals_to, first_invite_reaching, responses_to, TIMER_B,
};

/// When the caller's Timer A copies leave, in ms after her INVITE.
const COPIES: [u64; 6] = [500, 1_500, 3_500, 7_500, 15_500, 31_500];

/// One loss, its instants in ms after the INVITE, which leaves 1 ms after the
/// kill.
#[derive(Clone, Copy, Debug)]
struct Loss {
    read_dead: u64,
    restart: u64,
    read_alive: u64,
    /// The backup's router takes no turn from the first to the second.
    backup_still: Option<(u64, u64)>,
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
        let placement = cluster.place_next_call(&alice, "b1");
        cluster.fh.strike(Incident::PrimaryRestarted);
        cluster.kill_unannounced(&placement.primary);
        let sent = Instant::now() + Duration::from_millis(1);

        tokio::time::sleep_until(sent).await;
        let mut call =
            alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
        let (mut heard, mut dialog) = (None, None);
        for (at, event) in self.events() {
            tokio::time::sleep_until(sent + Duration::from_millis(at)).await;
            match event {
                Event::Copy if responses_to(&cluster, &alice).is_empty() => call.retransmit().await,
                Event::Look if heard.is_none() => {
                    if !finals_to(&cluster, &alice).is_empty() {
                        assert_bare(&call.expect(503).await);
                        heard = Some(Heard::Refused);
                    } else if first_invite_reaching(&cluster, bob.addr()).is_some() {
                        let mut uas = bob.receive("INVITE").await;
                        uas.respond(200, "OK").with_sdp(ANSWER).await;
                        call.expect(200).await;
                        dialog = Some(call.ack().await);
                        bob.receive("ACK").await;
                        heard = Some(Heard::Answered);
                    }
                }
                Event::Copy | Event::Look => {}
                fault => fault.strike(&mut cluster, &placement).await,
            }
            if heard.is_some() && at > self.read_alive.max(self.restart) + 1_000 {
                break;
            }
        }

        let heard = heard.unwrap_or_else(|| panic!("{self:?}: no final before Timer B"));
        if let Some(mut dialog) = dialog {
            scenario_harness::callflow::hangup(&mut dialog, &bob).await;
        }
        cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(5)).await;
        let finals = finals_to(&cluster, &alice);
        let one_outcome = finals.iter().all(|(status, _)| *status == finals[0].0);
        assert!(one_outcome, "{self:?}: {finals:?}");
        let rang = first_invite_reaching(&cluster, bob.addr()).is_some();
        assert_eq!(rang, heard == Heard::Answered, "{self:?}: who rang, {finals:?}");
        cluster.fh.assert_sip_rfc_clean(&name);
        cluster.fh.tear_down().await;
        heard
    }
}

impl Event {
    async fn strike(self, cluster: &mut Cluster, placement: &Placement) {
        let pace = cluster.fh.turn_points().router_pace().clone();
        match self {
            Event::BackupStill => pace.set(&placement.backup, Pace::Frozen),
            Event::BackupRuns => pace.set(&placement.backup, Pace::Free),
            Event::ReadDead => cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead),
            Event::ReadAlive => cluster.proxy.set_health(&placement.primary, WorkerHealth::Alive),
            Event::Restart => _ = cluster.restart_in_place(&placement.primary).await,
            Event::Copy | Event::Look => unreachable!("the play's own"),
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
        let loss = Loss { read_dead, restart, read_alive, backup_still };
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().start_paused(true).build().expect("a runtime");
        runtime.block_on(loss.play())
    });
    plays.collect()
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
