//! What a drawn re-attempt sets on a call: the caller's re-attempt, the
//! invited party's answer to a new call, the INVITE-scoped waivers on the
//! caller's agent, and the ending each shape keeps.

use callshapes::shapes::{basic_call, default_binder};
use scenario_harness::actor::{ActorScenario, GoalStep};
use scenario_harness::realcall::CallEnv;
use scenario_harness::Harness;

use super::{draw, REATTEMPT_RULES};
use crate::{payload, FuzzConfig, Rng};

/// Over many seeds at 100 %, every call draws a re-attempt on its caller and
/// a new-call answer on its callee, waived on the caller's agent and on
/// INVITE alone; a local refusal's INVITE requires the unknown extension its
/// re-attempt leaves out, and every shape but the released one keeps the
/// caller's INVITE (and its CANCEL) alone and ends on one refusal.
#[tokio::test(start_paused = true)]
async fn a_reattempt_draw_sets_its_caller_callee_waivers_and_ending() {
    let h = Harness::new("callfuzz-reattempt-draw");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t");
    let config = FuzzConfig { reattempt_pct: 100, ..FuzzConfig::default() };
    let mut afters = std::collections::BTreeSet::new();
    for seed in 0..64u64 {
        let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
        let mut notes = Vec::new();
        draw(&mut Rng::new(seed), &mut call, &config, &mut notes);
        let label = notes.iter().find_map(|n| n.strip_prefix("reattempt:")).expect("a draw");
        let after = label.split('/').next().unwrap_or_default().to_string();
        let caller = call.actors.iter().find(|a| a.role == "alice").expect("the caller");
        let re = caller.side_acts.reattempt.expect("the caller's re-attempt");
        let callee = call.actors.iter().find(|a| a.role == "bob").expect("the callee");
        let new_call = callee.side_acts.new_call.expect("the callee's new-call answer");
        assert_eq!(new_call.answer, re.answer, "seed {seed}: {label}");
        assert_eq!(new_call.unreached, after == "local420", "seed {seed}: {label}");
        assert_eq!(re.drops_require, after == "local420", "seed {seed}: {label}");
        let waived: Vec<_> =
            call.waivers.iter().filter(|w| REATTEMPT_RULES.contains(&w.rule.as_str())).collect();
        assert_eq!(waived.len(), REATTEMPT_RULES.len(), "seed {seed}: {label}");
        for w in waived {
            assert_eq!(w.party.as_deref(), Some("alice"), "seed {seed}: {label}");
            assert_eq!(w.method.as_deref(), Some("INVITE"), "seed {seed}: {label}");
        }
        if after != "released" {
            let steps: Vec<&GoalStep> = caller.goals.iter().map(|g| &g.step).collect();
            let cancels = after == "cancel487";
            assert_eq!(steps.len(), 1 + usize::from(cancels), "seed {seed}: {label}");
            assert!(matches!(steps[0], GoalStep::Invite { .. }), "seed {seed}: {label}");
            assert!(callee.goals.is_empty(), "seed {seed}: {label}");
            let code = match after.as_str() {
                "local420" => 420,
                "cancel487" => 487,
                relayed => relayed.trim_start_matches("relayed").parse().expect("a code"),
            };
            assert!(call.expect.accepts_final(code), "seed {seed}: {label}");
            assert!(!call.expect.accepts_final(200), "seed {seed}: {label}");
        }
        if let GoalStep::Invite { plan: Some(plan), .. } = &caller.goals[0].step {
            let requires = plan
                .headers
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case("Require") && v == payload::UNKNOWN_EXTENSION);
            assert_eq!(requires, after == "local420", "seed {seed}: {label}");
        }
        afters.insert(after);
    }
    let all = ["cancel487", "local420", "relayed480", "relayed486", "relayed603", "released"];
    assert_eq!(afters, all.into_iter().map(String::from).collect(), "every shape is drawn");
    h.finish().await;
}

/// A run whose network loses or echoes draws no re-attempt.
#[tokio::test(start_paused = true)]
async fn a_faulted_run_draws_no_reattempt() {
    let h = Harness::new("callfuzz-reattempt-faulted");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t");
    for (lossy, echoes) in [(true, false), (false, true)] {
        let config = FuzzConfig { reattempt_pct: 100, lossy, echoes, ..FuzzConfig::default() };
        for seed in 0..16u64 {
            let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
            draw(&mut Rng::new(seed), &mut call, &config, &mut Vec::new());
            assert!(call.actors.iter().all(|a| a.side_acts.reattempt.is_none()), "seed {seed}");
        }
    }
    h.finish().await;
}
