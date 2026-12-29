//! The table drives every dimension: each is drawn only where the call meets
//! its needs, a call holds one act after its end at most, and each draws from
//! its own stream.

use callshapes::shapes::{basic_call, default_binder};
use scenario_harness::actor::answers::Reply;
use scenario_harness::actor::{ActorCall, ActorScenario, Barrier, Goal, GoalStep};
use scenario_harness::realcall::CallEnv;
use scenario_harness::Harness;
use sip_message::DelayedAutomatic;

use super::*;

/// Every rate at 0 but `dim`'s at 100.
fn only(dim: Dim) -> FuzzConfig {
    let mut config = FuzzConfig::default();
    for row in &TABLE {
        config.rates.set(row.dim, 0);
    }
    config.with(dim, 100)
}

/// The notes `dim` alone draws on `call` from `seed`.
fn drawn(dim: Dim, mut call: ActorCall, config: &FuzzConfig, seed: u64) -> Vec<String> {
    let mut notes = Vec::new();
    draw(&Rng::new(seed), &mut call, config, &mut notes, &[dim]);
    notes
}

#[test]
fn the_table_lists_each_dimension_once_in_its_order() {
    for (i, row) in TABLE.iter().enumerate() {
        assert_eq!(row.dim as usize, i, "{}", row.word);
    }
}

/// The dimensions a call withholding its ACK never draws: each uses or ends
/// the dialog its give-up is judged on.
const NOT_WITHHELD: [Dim; 8] = [
    Dim::Cancel,
    Dim::Reattempt,
    Dim::Info,
    Dim::AckHold,
    Dim::PrackHold,
    Dim::Stray,
    Dim::StrayLate,
    Dim::Copy,
];

/// The dimensions a lossy or echoing network never draws: each is timed 1 s
/// or more off a hold its faults would move.
const NOT_FAULTED: [Dim; 2] = [Dim::Reattempt, Dim::Copy];

/// The dimensions a call its caller CANCELs never draws, a second CANCEL
/// ahead of the caller's own among them.
const NOT_CANCELLING: [Dim; 3] = [Dim::Cancel, Dim::Stray, Dim::StrayLate];

/// The dimensions a call whose callee answers no PRACK never draws: each waits
/// for the finals its sender is owed.
const NOT_UNPRACKED: [Dim; 2] = [Dim::Info, Dim::Stray];

/// The dimensions a call with its caller alone never draws.
const NOT_ALONE: [Dim; 1] = [Dim::Copy];

/// At 100 %, every dimension draws on the basic call, and never where it is
/// stated not to: on a party withholding its ACK, on a lossy or echoing
/// network, on a call its caller CANCELs, on one whose callee answers no
/// PRACK, on a call with its caller alone.
#[tokio::test(start_paused = true)]
async fn a_dimension_is_drawn_only_where_the_call_meets_its_needs() {
    let h = Harness::new("callfuzz-dims-needs");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t");
    let basic = || basic_call(default_binder()).build(&env).expect("the basic call builds");
    let withheld = || {
        let mut call = basic();
        call.actors[0].delayed.push(DelayedAutomatic::establishing_ack_withheld());
        call
    };
    let cancelling = || {
        let mut call = basic();
        call.actors[0].goals.push(Goal::new(Barrier::None, GoalStep::Cancel { stated: vec![] }));
        call
    };
    let unpracked = || {
        let mut call = basic();
        call.actors[1].answers.prack = Reply::Never;
        call
    };
    let alone = || {
        let mut call = basic();
        call.actors.truncate(1);
        call
    };
    for row in TABLE.iter().filter(|row| matches!(row.draw, Draw::Call(_) | Draw::Party(_))) {
        let config = only(row.dim);
        let faulted = [FuzzConfig { lossy: true, ..config }, FuzzConfig { echoes: true, ..config }];
        let notes: Vec<Vec<String>> =
            (0..32).map(|seed| drawn(row.dim, basic(), &config, seed)).collect();
        let drawn_on_basic = notes.iter().any(|notes| !notes.is_empty());
        for note in notes.iter().flatten() {
            assert_eq!(drawn_in(note), [row.dim], "{note} names its dimension alone");
        }
        assert!(drawn_on_basic, "{} draws on the basic call", row.word);
        for seed in 0..32 {
            let mut missed: Vec<(&str, Vec<String>)> = Vec::new();
            if NOT_FAULTED.contains(&row.dim) {
                for faulted in &faulted {
                    missed.push(("faulted", drawn(row.dim, basic(), faulted, seed)));
                }
            }
            if NOT_CANCELLING.contains(&row.dim) {
                missed.push(("cancelling", drawn(row.dim, cancelling(), &config, seed)));
            }
            if NOT_UNPRACKED.contains(&row.dim) {
                missed.push(("unpracked", drawn(row.dim, unpracked(), &config, seed)));
            }
            if NOT_ALONE.contains(&row.dim) {
                missed.push(("alone", drawn(row.dim, alone(), &config, seed)));
            }
            if NOT_WITHHELD.contains(&row.dim) {
                missed.push(("withheld", drawn(row.dim, withheld(), &config, seed)));
            }
            for (call, notes) in missed {
                assert!(notes.is_empty(), "{} on a {call} call, seed {seed}: {notes:?}", row.word);
            }
        }
    }
    h.finish().await;
}

/// A change of the audio is named by its party and its word.
#[test]
fn a_change_of_the_audio_names_its_dimension() {
    let draw =
        "by=caller | audio alice:leap(ts wraps)@4864ms bob:early-talk(200ms) | Wrap jitter<9ms";
    assert_eq!(drawn_in(draw), [Dim::Jitter, Dim::Leap, Dim::EarlyTalk]);
}

/// With every act after the end drawn often, no call holds two.
#[tokio::test(start_paused = true)]
async fn a_call_holds_one_act_after_its_end_at_most() {
    let h = Harness::new("callfuzz-dims-claims");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t");
    let claiming: Vec<Dim> = TABLE.iter().filter(|r| r.claims_the_end).map(|r| r.dim).collect();
    let config = claiming.iter().fold(FuzzConfig::default(), |c, &d| c.with(d, 60));
    let mut kinds_seen = [0usize; 3];
    for seed in 0..300 {
        let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
        draw(&Rng::new(seed), &mut call, &config, &mut Vec::new(), &claiming);
        let acts = &call.actors;
        let kinds = [
            acts.iter().any(|a| a.side_acts.reattempt.is_some()),
            acts.iter().any(|a| a.side_acts.after_end.is_some()),
            acts.iter().any(|a| a.side_acts.late_copy.is_some()),
        ];
        assert!(kinds.iter().filter(|k| **k).count() <= 1, "seed {seed}: {kinds:?}");
        for (seen, kind) in kinds_seen.iter_mut().zip(kinds) {
            *seen += usize::from(kind);
        }
    }
    assert!(kinds_seen.iter().all(|&n| n > 10), "each act is drawn: {kinds_seen:?}");
    h.finish().await;
}

/// A dimension's rate changes no other dimension's draws: the parties behind
/// a NAT and their Contact forms are the same with video on every party or
/// on none.
#[tokio::test(start_paused = true)]
async fn a_dimension_draws_from_its_own_stream() {
    let h = Harness::new("callfuzz-dims-streams");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t");
    let notes = |video: u64, seed: u64| {
        let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
        let config = FuzzConfig::default().with(Dim::Video, video);
        let mut notes = Vec::new();
        crate::perturb(&mut Rng::new(seed), &mut call, &config, &mut notes);
        notes.retain(|n| n.starts_with("nat(") || n.starts_with("contact("));
        notes
    };
    for seed in 0..64 {
        assert_eq!(notes(0, seed), notes(100, seed), "seed {seed}");
    }
    h.finish().await;
}
