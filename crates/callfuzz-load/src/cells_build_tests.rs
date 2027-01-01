//! What [`Cells`] builds: the nth call placed is the run seed's and n's
//! alone, whatever token the environment gives it.

use callfuzz::dims::{Draw, TABLE};
use callfuzz::Requester;
use scenario_harness::actor::{ActorSpec, Goal, SessionChange};
use scenario_harness::Harness;
use serde_json::{json, Value};

use super::*;
use crate::audio::{CALLEE, CALLER};

/// Where a party's media is said to be.
const MEDIA: &str = "192.0.2.1:40000";

/// One call built: the seed and the draw recorded for it, then every party's
/// goals, the environment's own token left out of their text.
type Built = (u64, String, Vec<String>);

/// The first `count` calls `config` builds between two parties, each under a
/// token of its own that names `run`.
async fn built(run: &str, config: FuzzConfig, count: u64) -> Vec<Built> {
    let h = Harness::new(format!("cells-built-{run}"));
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let config = FuzzConfig { replayed_call_id: true, ..config };
    let cells = Cells::new(&Filter::parse("xfer=none").unwrap(), config).unwrap();
    let mut calls = Vec::new();
    for n in 0..count {
        let token = format!("{run}-token-{n}");
        let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", &*token);
        let call = cells.build(&env).expect("the call builds");
        let goals = call.actors.iter().flat_map(|a| {
            let text = |step| format!("{} {step:?}", a.role).replace(&token, "<token>");
            a.goals.iter().map(move |g| text(&g.step))
        });
        let goals = goals.collect();
        let drawn = callfuzz::drawn().lock().unwrap().remove(&token).expect("the draw is kept");
        calls.push((drawn.seed, drawn.desc, goals));
    }
    h.finish().await;
    calls
}

#[tokio::test(start_paused = true)]
async fn two_runs_of_one_seed_build_the_same_calls_under_different_tokens() {
    let config = |run_seed| FuzzConfig { run_seed, ..FuzzConfig::default() };
    let first = built("first", config(7), 40).await;
    let second = built("second", config(7), 40).await;
    for (n, (one, other)) in first.iter().zip(&second).enumerate() {
        assert_eq!(one, other, "call {n}");
    }
    let seeds: std::collections::BTreeSet<u64> = first.iter().map(|(seed, ..)| *seed).collect();
    assert_eq!(seeds.len(), first.len(), "each call of a run draws a seed of its own");
    assert_ne!(first, built("another-seed", config(8), 40).await);
}

#[tokio::test(start_paused = true)]
async fn a_call_built_alone_from_its_seed_is_the_call_of_the_run() {
    let run = built("run", FuzzConfig { run_seed: 7, ..FuzzConfig::default() }, 40).await;
    for call in &run[30..] {
        let alone = FuzzConfig { run_seed: 8, call_seed: Some(call.0), ..FuzzConfig::default() };
        assert_eq!(&built("alone", alone, 1).await[0], call);
    }
}

/// The parties of a cell may refuse a renegotiation.
#[tokio::test(start_paused = true)]
async fn a_party_drawn_to_answer_late_may_refuse_a_renegotiation() {
    let h = Harness::new("cells-refusals");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let config = FuzzConfig::default().with(callfuzz::Dim::Answers, 100);
    let cells = Cells::new(&Filter::default(), config).unwrap();
    let refuses = |n: &usize| {
        let token = format!("refusals-{n}");
        let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", token);
        let call = cells.build(&env).expect("the call builds");
        let answers = call.actors.iter().map(|a| a.answers);
        answers.into_iter().any(|a| a.reinvite.refuse.or(a.update.refuse).is_some())
    };
    assert!((0..40).filter(refuses).count() > 10);
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_party_given_a_media_address_states_it() {
    let h = Harness::new("cells-media");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let cells = Cells::new(&Filter::parse("xfer=none").unwrap(), FuzzConfig::default());
    let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "cells-media");
    env.media = vec![("bob", "192.0.2.2:40000".parse().unwrap())];
    let call = cells.unwrap().build(&env).expect("the call builds");
    let stating = |a: &&scenario_harness::actor::ActorSpec| {
        format!("{:?}", a.media).contains("address: Some(192.0.2.2:40000)")
    };
    let stating: Vec<&str> = call.actors.iter().filter(stating).map(|a| a.role).collect();
    assert_eq!(stating, ["bob"]);
    h.finish().await;
}

/// What the audio draws moves the BYE of a call that talks and nothing else
/// of what its parties do, and its parties dial only where the description
/// each was given binds telephone events. A move alone is a message more.
#[tokio::test(start_paused = true)]
async fn the_audio_drawn_moves_the_bye_alone() {
    let h = Harness::new("cells-built-audio");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let audio = TABLE.iter().filter(|row| matches!(row.draw, Draw::Audio));
    let silent = audio.fold(FuzzConfig::default(), |config, row| config.with(row.dim, 0));
    let of = |config: FuzzConfig, n: u64, token: &str| {
        let config = config.with(callfuzz::Dim::Codecs, 60);
        let config = FuzzConfig { call_seed: Some(n), replayed_call_id: true, ..config };
        let cells = Cells::new(&Filter::parse("xfer=none").unwrap(), config).unwrap();
        let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", token);
        env.media = [CALLER, CALLEE].map(|role| (role, MEDIA.parse().unwrap())).to_vec();
        (cells.build(&env).expect("the call builds"), cells.audio_of(n).unwrap())
    };
    let (mut moved, mut dialled) = (0, 0);
    for n in 0..300 {
        let still =
            FuzzConfig::default().with(callfuzz::Dim::Move, 0).with(callfuzz::Dim::Refer, 0);
        let (drawn, audio) = of(still, n, "t");
        let (plain, _) = of(silent, n, "t");
        for (one, other) in drawn.actors.iter().zip(&plain.actors) {
            assert_eq!(format!("{:?}", one.media), format!("{:?}", other.media));
            assert_eq!(one.goals.len(), other.goals.len());
            for (one, other) in one.goals.iter().zip(&other.goals) {
                assert_eq!(format!("{:?}", one.step), format!("{:?}", other.step), "call {n}");
                let bye = matches!(one.step, GoalStep::Bye | GoalStep::ByeWith { .. });
                assert!(one.delay == other.delay || bye, "call {n}: {:?}", one.step);
                moved += u32::from(one.delay != other.delay);
            }
        }
        if audio.to_string().contains(":digits(") {
            let binds = |actor: &ActorSpec| format!("{:?}", actor.media).contains("Wide");
            assert!(drawn.actors.iter().all(binds), "call {n}: {audio}");
            dialled += 1;
        }
    }
    assert!(moved > 50 && dialled > 30, "{moved} moved, {dialled} dialled");
    h.finish().await;
}

/// The gap states when a call's changes come: with one of 1200 to 2000 ms and
/// with none a seed's parties send the same messages, but for the acts a short
/// gap adds, and its re-offers alone come sooner.
#[tokio::test(start_paused = true)]
async fn a_change_gap_moves_instants_and_no_message() {
    let h = Harness::new("cells-gaps");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let of = |gap: &str, n: u64| {
        let config = FuzzConfig::default().with(callfuzz::Dim::Move, 0);
        let config = FuzzConfig {
            call_seed: Some(n),
            replayed_call_id: true,
            change_gap: gap.parse().unwrap(),
            ..config
        };
        let cells = Cells::new(&Filter::parse("xfer=none").unwrap(), config).unwrap();
        let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "gaps");
        env.media = [CALLER, CALLEE].map(|role| (role, MEDIA.parse().unwrap())).to_vec();
        let call = cells.build(&env).expect("the call builds");
        let draw = callfuzz::drawn().lock().unwrap().remove("gaps").expect("the draw is kept");
        (call, draw.desc.rsplit(" | ").next().map(str::to_owned))
    };
    let mut sooner = 0;
    for n in 0..300 {
        let ((slow, one), (quick, other)) = (of("1200-2000", n), of("0", n));
        assert_eq!(one, other, "call {n}");
        for (slow, quick) in slow.actors.iter().zip(&quick.actors) {
            assert_eq!(format!("{:?}", slow.media), format!("{:?}", quick.media));
            let steps = |actor: &ActorSpec| -> Vec<String> {
                actor.goals.iter().map(|goal| format!("{:?}", goal.step)).collect()
            };
            assert_eq!(steps(slow), steps(quick), "call {n}");
            for (slow, quick) in slow.goals.iter().zip(&quick.goals) {
                let reoffers = matches!(slow.step, GoalStep::Reoffer { .. });
                let by = slow.delay.saturating_sub(quick.delay);
                assert!(!reoffers || (1200..2000).contains(&by.as_millis()), "call {n}: {by:?}");
                sooner += usize::from(reoffers);
            }
        }
    }
    assert!(sooner > 30, "{sooner}");
    h.finish().await;
}

/// A run's seeds, each of which replays its audio.
#[test]
fn a_seed_draws_the_same_audio_in_every_version_at_long_gaps() {
    let config = FuzzConfig { change_gap: "1200-2000".parse().unwrap(), ..Default::default() };
    let filter = "xfer=none,talk=short,end!=keepalive-unanswered|prack-unanswered";
    let cells = Cells::new(&Filter::parse(filter).unwrap(), config).unwrap();
    for (seed, drawn) in [
        (
            0x83c5_ab37_d460_8d23,
            "alice:digits(1,1500ms)@200ms bob:leap(seq,ts wrap)@380ms \
             bob:leap(ts+0ms,seq-20000)@1801ms alice:digits(7,60ms)@1999ms \
             alice:digits(12,40ms)@2299ms alice:digits(4,1000ms)@2499ms",
        ),
        (
            0x83a7_3e37_d446_d65d,
            "bob:late(50ms,jitter 0ms)@0ms bob:leap(seq wraps)@800ms \
             alice:leap(ts+160ms,seq-20000,unmarked)@1960ms alice:outage(200ms)@2082ms \
             bob:move(new source,old port on 3000ms)",
        ),
        (
            0x43c6_ad96_c914_4a49,
            "bob:loss(1%,3 in a row)@0ms bob:digits(6,100ms)@200ms bob:digits(9,100ms)@404ms \
             alice:leap(ts wraps)@680ms bob:leap(ts wraps)@740ms alice:source(new+0ms)@1837ms \
             alice:digits(2,100ms)@2037ms",
        ),
    ] {
        assert_eq!(cells.audio_of(seed).unwrap().to_string(), format!("audio {drawn}"));
    }
}

/// A call given an address to move a party to re-INVITEs to it once, last of
/// all but its BYE; the peer of a move drawn refused refuses from there on, no
/// earlier, and the draw says so.
#[tokio::test(start_paused = true)]
async fn a_move_is_the_last_act_of_its_party_and_its_refusal_is_drawn() {
    let h = Harness::new("cells-moves");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let to = "192.0.2.2:40004".parse().unwrap();
    let config = TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0));
    let config = config.with(callfuzz::Dim::Move, 100);
    let config = FuzzConfig { change_gap: "1200".parse().unwrap(), ..config };
    let (mut refused, mut still) = (0, 0);
    for n in 0..200 {
        let config = FuzzConfig { call_seed: Some(n), ..config };
        let cells = Cells::new(&Filter::parse("xfer=none").unwrap(), config).unwrap();
        let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "moves");
        env.media = [CALLER, CALLEE].map(|role| (role, MEDIA.parse().unwrap())).to_vec();
        env.media.extend(crate::audio::MOVED_ROLES.map(|role| (role, to)));
        let call = cells.build(&env).expect("the call builds");
        let drawn = callfuzz::drawn().lock().unwrap().remove("moves").expect("the draw is kept");
        let is_move = |step: &GoalStep| matches!(step, GoalStep::Reoffer { change: SessionChange::Move(at), .. } if *at == to);
        let ends = |step: &GoalStep| matches!(step, GoalStep::Bye | GoalStep::ByeWith { .. });
        let mut moves = 0;
        for actor in &call.actors {
            if let Some(at) = actor.goals.iter().position(|goal| is_move(&goal.step)) {
                assert!(actor.goals[at + 1..].iter().all(|goal| ends(&goal.step)), "call {n}");
                moves += 1;
            }
            let refuses =
                |goal: &&_| matches!(goal, Goal { step: GoalStep::RefuseReinvites(_), .. });
            let refusing = actor.goals.iter().filter(refuses).count();
            assert!(actor.answers.reinvite.refuse.is_none());
            refused += refusing;
            assert!(refusing == 0 || !drawn.refusals.is_empty(), "call {n}");
        }
        let drawn_move = cells.audio_of(n).unwrap().moves().is_some();
        assert_eq!(moves, usize::from(drawn_move), "call {n}");
        still += usize::from(!drawn_move);
    }
    assert!(refused > 10 && still > 10, "{refused} refused, {still} without a move");
    h.finish().await;
}

/// Where the gap is short most moves open a row: its party goes to and fro
/// between its two ports, no re-offer of its own refused.
#[tokio::test(start_paused = true)]
async fn a_short_gap_puts_moves_in_a_row() {
    let h = Harness::new("cells-rows");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let (own, to) = (MEDIA.parse().unwrap(), "192.0.2.2:40004".parse().unwrap());
    let config = TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0));
    let config = config.with(callfuzz::Dim::Move, 100).with(callfuzz::Dim::Answers, 100);
    let mut rows = std::collections::BTreeMap::new();
    for n in 0..200 {
        let config = FuzzConfig { call_seed: Some(n), ..config };
        let filter = Filter::parse("xfer=none,then=bye,end=caller-bye").unwrap();
        let cells = Cells::new(&filter, config).unwrap();
        let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "rows");
        env.media = [CALLER, CALLEE].map(|role| (role, own)).to_vec();
        env.media.extend(crate::audio::MOVED_ROLES.map(|role| (role, to)));
        let call = cells.build(&env).expect("the call builds");
        let moved = |goal: &Goal| match goal.step {
            GoalStep::Reoffer { change: SessionChange::Move(at), .. } => Some(at),
            _ => None,
        };
        let goals = call.actors.iter().flat_map(|actor| &actor.goals);
        let moves: Vec<_> = goals.clone().filter_map(moved).collect();
        let reoffers = goals.filter(|goal| matches!(goal.step, GoalStep::Reoffer { .. })).count();
        assert_eq!(moves, [to, own].into_iter().cycle().take(moves.len()).collect::<Vec<_>>());
        if reoffers > 2 {
            let refuses = |a: &ActorSpec| a.answers.reinvite.refuse.or(a.answers.update.refuse);
            assert!(call.actors.iter().all(|actor| refuses(actor).is_none()), "call {n}");
        }
        *rows.entry(reoffers).or_insert(0) += 1;
    }
    assert!((3..=5).all(|reoffers| rows.contains_key(&reoffers)), "{rows:?}");
    h.finish().await;
}

/// What a call built with `config` draws beside its audio, and what it sends.
async fn built_as(config: FuzzConfig, count: u64) -> Vec<(ActorCall, callfuzz::Drawn)> {
    let h = Harness::new("cells-built-as");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let to = "192.0.2.2:40004".parse().unwrap();
    let build = |n| {
        let config = FuzzConfig { call_seed: Some(n), replayed_call_id: true, ..config };
        let filter = Filter::parse("xfer=none,then=bye,end=caller-bye").unwrap();
        let cells = Cells::new(&filter, config).unwrap();
        let token = format!("built-as-{}-{n}", config.change_gap);
        let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", &token);
        env.media = [CALLER, CALLEE].map(|role| (role, MEDIA.parse().unwrap())).to_vec();
        env.media.extend(crate::audio::MOVED_ROLES.map(|role| (role, to)));
        let call = cells.build(&env).expect("the call builds");
        let drawn = callfuzz::drawn().lock().unwrap().remove(&token).expect("the draw is kept");
        (call, drawn)
    };
    let built = (0..count).map(build).collect();
    h.finish().await;
    built
}

/// The goals of `call` that change its session.
fn reoffers(call: &ActorCall) -> Vec<&Goal> {
    let goals = call.actors.iter().flat_map(|actor| &actor.goals);
    goals.filter(|goal| matches!(goal.step, GoalStep::Reoffer { .. })).collect()
}

/// A row takes the refusals drawn from its call alone: whatever else is drawn is
/// what a long gap draws, and the draw says which refusals none gives.
#[tokio::test(start_paused = true)]
async fn a_row_moves_nothing_drawn_after_it() {
    let config =
        FuzzConfig::default().with(callfuzz::Dim::Move, 100).with(callfuzz::Dim::Answers, 100);
    let of = |gap: &str| FuzzConfig { change_gap: gap.parse().unwrap(), ..config };
    let (slow, quick) = (built_as(of("1200-2000"), 200).await, built_as(of("0"), 200).await);
    let beside = |drawn: &callfuzz::Drawn| drawn.desc.rsplit(" | ").next().map(str::to_owned);
    let refuses = |(_, method, status, _): &callfuzz::Refusal| {
        ["INVITE", "UPDATE"].contains(method) && [488, 500].contains(status)
    };
    let mut untold = 0;
    for ((alone, one), (call, other)) in slow.iter().zip(&quick) {
        assert_eq!(beside(one), beside(other));
        if reoffers(call).len() > reoffers(alone).len() {
            assert!(!other.refusals.iter().any(refuses), "{other:?}");
            untold += usize::from(one.refusals.iter().any(refuses));
        }
    }
    assert!(untold > 20, "{untold}");
}

/// Each change of a row comes its own gap after the one before.
#[tokio::test(start_paused = true)]
async fn each_change_of_a_row_draws_its_own_gap() {
    let config = TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0));
    let config = config.with(callfuzz::Dim::Move, 100);
    let config = FuzzConfig { change_gap: "300-700".parse().unwrap(), ..config };
    let (mut rows, mut uneven) = (0, 0);
    for (call, drawn) in built_as(config, 200).await {
        let reoffers = reoffers(&call);
        let first = reoffers.iter().position(|goal| {
            matches!(goal.step, GoalStep::Reoffer { change: SessionChange::Move(_), .. })
        });
        let row = first.map(|first| &reoffers[first + 1..]).unwrap_or_default();
        let gaps: Vec<_> = row.iter().map(|goal| goal.delay.as_millis()).collect();
        assert!(gaps.iter().all(|ms| (300..=700).contains(ms)), "{gaps:?}: {drawn:?}");
        rows += usize::from(gaps.len() > 1);
        uneven += usize::from(gaps.windows(2).any(|two| two[0] != two[1]));
    }
    assert!(rows > 30 && uneven * 10 > rows * 9, "{uneven} of {rows}");
}

/// The REFER drawn is one party's, its refusal drawn with it; a call whose
/// audio no one plays sends none.
#[tokio::test(start_paused = true)]
async fn a_refused_transfer_is_sent_where_the_audio_plays() {
    let h = Harness::new("cells-refers");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let config = TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0));
    let config = config.with(callfuzz::Dim::Refer, 100);
    let mut asked = std::collections::BTreeMap::new();
    for (n, plays) in (0..100).flat_map(|n| [(n, true), (n, false)]) {
        let config = FuzzConfig { call_seed: Some(n), ..config };
        let filter = Filter::parse("xfer=none,end=caller-bye").unwrap();
        let cells = Cells::new(&filter, config).unwrap();
        let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "refers");
        env.media =
            plays.then(|| (CALLER, "192.0.2.1:40000".parse().unwrap())).into_iter().collect();
        let call = cells.build(&env).expect("the call builds");
        let drawn = callfuzz::drawn().lock().unwrap().remove("refers").expect("the draw is kept");
        let refers = |goal: &&_| matches!(goal, Goal { step: GoalStep::Refer { .. }, .. });
        let senders = call.actors.iter().filter(|actor| actor.goals.iter().any(|g| refers(&g)));
        let senders: Vec<_> = senders.map(|actor| actor.role == CALLER).collect();
        let refusals = drawn.refusals.iter().filter(|(_, method, ..)| *method == "REFER");
        let refusals: Vec<_> = refusals.map(|(by, ..)| *by == Requester::Caller).collect();
        assert_eq!((senders.len(), &senders), (usize::from(plays), &refusals), "call {n}");
        senders.into_iter().for_each(|caller| *asked.entry(caller).or_insert(0) += 1);
    }
    assert!(asked.len() == 2 && asked.values().all(|calls| *calls > 20), "{asked:?}");
    h.finish().await;
}

/// A call whose parties are given no media address talks no longer than its
/// cell states, whatever its audio would have been, and its draw states none.
#[tokio::test(start_paused = true)]
async fn a_call_no_party_talks_in_is_the_one_its_cell_states() {
    let h = Harness::new("cells-silent");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let config = TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0));
    for n in 0..40 {
        let config = FuzzConfig { call_seed: Some(n), ..config }.with(callfuzz::Dim::Silence, 100);
        let filter = Filter::parse("xfer=none,talk=short,end=caller-bye").unwrap();
        let cells = Cells::new(&filter, config).unwrap();
        let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "silent");
        let call = cells.build(&env).expect("the call builds");
        let drawn = callfuzz::drawn().lock().unwrap().remove("silent").expect("the draw is kept");
        assert!(!drawn.desc.contains("audio"), "{}", drawn.desc);
        let goals = call.actors.iter().flat_map(|actor| &actor.goals);
        let mut byes = goals.filter(|goal| matches!(goal.step, GoalStep::Bye));
        assert!(byes.all(|bye| bye.delay <= generator::SHORT_TALK), "call {n}");
    }
    h.finish().await;
}

/// A callee that never answers the caller's PRACK leaves that one request
/// unanswered: its failure is not the system's. A second of the call is, and so
/// is the callee's own, another method's, one refused, and one of a call drawn
/// otherwise.
#[tokio::test(start_paused = true)]
async fn the_request_a_draw_leaves_unanswered_is_excused_alone() {
    let h = Harness::new("cells-unanswered");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let drawn_as = |filter: &str| {
        let cells = Cells::new(&Filter::parse(filter).unwrap(), FuzzConfig::default()).unwrap();
        let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "unanswered");
        cells.build(&env).expect("the call builds");
        callfuzz::drawn().lock().unwrap().remove("unanswered").expect("the draw is kept")
    };
    let silent = drawn_as("end=prack-unanswered");
    let other = drawn_as("end=caller-bye,1xx=reliable,xfer=none");
    let request =
        |method: &str| json!({ "kind": "dialog_request", "method": method, "code": null });
    let left = |draw: &callfuzz::Drawn, failures: &[&Value]| {
        callfuzz::join::unasked(&json!({ "failures": failures }), Some(draw)).len()
    };
    let prack = request("PRACK");
    assert_eq!(left(&silent, &[&prack]), 0);
    assert_eq!(left(&silent, &[&prack, &prack]), 1);
    assert_eq!(left(&other, &[&prack]), 1);
    let mut refused = prack.clone();
    refused["code"] = json!(500);
    let mut callee_s = prack;
    callee_s["leg"] = json!("bob");
    for failure in [refused, callee_s, request("INFO")] {
        assert_eq!(left(&silent, &[&failure]), 1, "{failure}");
    }
    h.finish().await;
}
