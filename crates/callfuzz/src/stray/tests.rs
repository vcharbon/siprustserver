//! The waivers a drawn stray registers name the party the audit charges, and
//! strays ride only the dialogs the call confirms.

use callshapes::shapes::{basic_call, default_binder};
use scenario_harness::actor::{
    ActorCall, ActorScenario, Barrier, Branch, Disposition, Expect, Goal, GoalStep,
};
use scenario_harness::realcall::CallEnv;
use scenario_harness::Harness;

use crate::dims::Dim;
use crate::{FuzzConfig, Rng};

fn draw(rng: &mut Rng, call: &mut ActorCall, config: &FuzzConfig, notes: &mut Vec<String>) {
    crate::dims::draw(rng, call, config, notes, &[Dim::Stray, Dim::StrayLate]);
}

fn always() -> FuzzConfig {
    FuzzConfig::default().with(Dim::Stray, 100).with(Dim::StrayLate, 100)
}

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
    let config = always();
    let mut callee_waived = false;
    for seed in 0..64u64 {
        let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
        assert!(call.actors.iter().any(|a| a.role == "bob"), "the shape's callee role");
        let mut notes = Vec::new();
        draw(&mut Rng::new(seed), &mut call, &config, &mut notes);
        for w in call.waivers().iter().filter(|w| w.method.as_deref() != Some("INVITE")) {
            let party = w.party.as_deref().expect("a party-scoped waiver");
            assert!(["alice", "callee"].contains(&party), "seed {seed}: {party} {notes:?}");
            callee_waived |= party == "callee";
        }
    }
    assert!(callee_waived, "some seed draws the callee's stray");
    h.finish().await;
}

/// No stray rides a party whose dialog the call never confirms: a callee
/// that rejects sends none, nor does any party of a call its caller CANCELs.
#[tokio::test(start_paused = true)]
async fn a_stray_is_drawn_only_on_a_dialog_the_call_confirms() {
    let h = Harness::new("callfuzz-stray-reach");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t");
    let config = always();
    let strays = |seed: u64, mutate: &dyn Fn(&mut ActorCall)| {
        let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
        mutate(&mut call);
        let mut notes = Vec::new();
        draw(&mut Rng::new(seed), &mut call, &config, &mut notes);
        notes
    };
    let reject = |call: &mut ActorCall| {
        call.actors.iter_mut().filter(|a| a.role == "bob").for_each(|a| {
            a.disposition = Disposition::Reject(486);
        });
    };
    let cancel = |call: &mut ActorCall| {
        let cancel = Goal::new(Barrier::None, GoalStep::Cancel { stated: vec![] });
        call.actors
            .iter_mut()
            .filter(|a| a.role == "alice")
            .for_each(|a| a.goals.push(cancel.clone()));
    };
    for seed in 0..64u64 {
        let rejected = strays(seed, &reject);
        assert!(!rejected.iter().any(|n| n.contains("(bob)")), "seed {seed}: {rejected:?}");
        assert!(strays(seed, &cancel).is_empty(), "seed {seed}: a cancelled call's strays");
        assert!(!strays(seed, &|_| {}).is_empty(), "seed {seed}: the plain call's strays");
    }
    h.finish().await;
}

/// Strays ride the caller and the callee roles the config names alone: a
/// party in any other role (a media server's leg) sends none, and a caller
/// whose call only expects a refusal sends none either.
#[tokio::test(start_paused = true)]
async fn a_stray_rides_only_the_answered_caller_and_the_named_callees() {
    let h = Harness::new("callfuzz-stray-senders");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t");
    let strays = |seed: u64, config: &FuzzConfig, mutate: &dyn Fn(&mut ActorCall)| {
        let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
        mutate(&mut call);
        let mut notes = Vec::new();
        draw(&mut Rng::new(seed), &mut call, config, &mut notes);
        notes
    };
    let unnamed = FuzzConfig { callees: &["callee"], ..always() };
    let refused = |call: &mut ActorCall| call.expect = Expect::one(Branch::rejected(486));
    let mut caller_sent = false;
    for seed in 0..64u64 {
        let notes = strays(seed, &unnamed, &|_| {});
        assert!(!notes.iter().any(|n| n.contains("(bob)")), "seed {seed}: {notes:?}");
        caller_sent |= notes.iter().any(|n| n.contains("(alice)"));
        let notes = strays(seed, &always(), &refused);
        assert!(!notes.iter().any(|n| n.contains("(alice)")), "seed {seed}: {notes:?}");
    }
    assert!(caller_sent, "the answered caller sends some");
    h.finish().await;
}
