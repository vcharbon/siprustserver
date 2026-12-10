//! The waivers a drawn stray registers name the party the audit charges.

use callshapes::shapes::{basic_call, default_binder};
use scenario_harness::actor::ActorScenario;
use scenario_harness::realcall::CallEnv;
use scenario_harness::Harness;

use super::{draw, STRAY_RULES};
use crate::{FuzzConfig, Rng};

/// A callee whose agent is bound under a name other than its actor role (a
/// load lane binds each leg under its shape's leg role): every stray waiver
/// names the sender's agent, never the role, so the audit's charge to that
/// agent finds it.
#[tokio::test(start_paused = true)]
async fn a_stray_waiver_names_the_senders_agent_not_its_role() {
    let h = Harness::new("callfuzz-stray-party");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let callee = h.agent("callee", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &callee, None, callee.addr(), "X-Test", "t");
    let config = FuzzConfig { stray_pct: 100, ..FuzzConfig::default() };
    let mut callee_waived = false;
    for seed in 0..64u64 {
        let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
        assert!(call.actors.iter().any(|a| a.role == "bob"), "the shape's callee role");
        let mut notes = Vec::new();
        draw(&mut Rng::new(seed), &mut call, &config, &mut notes);
        for w in call.waivers.iter().filter(|w| STRAY_RULES.contains(&w.rule.as_str())) {
            let party = w.party.as_deref().expect("a party-scoped waiver");
            assert!(["alice", "callee"].contains(&party), "seed {seed}: {party} {notes:?}");
            callee_waived |= party == "callee";
        }
    }
    assert!(callee_waived, "some seed draws the callee's stray");
    h.finish().await;
}
