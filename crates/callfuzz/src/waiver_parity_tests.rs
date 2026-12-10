//! The waivers each endpoint's spec derives cover no more than the hand-built
//! ones the plan and the draws register: equal but for the stray rules of a
//! method the stray does not carry.

use std::collections::BTreeSet;
use std::sync::Arc;

use callshapes::generator;
use callshapes::shapes::default_binder;
use scenario_harness::actor::{ActorScenario, ActorSpec};
use scenario_harness::realcall::CallEnv;
use scenario_harness::{Harness, WaiverScope};

use crate::*;

type Key = (String, Option<String>, Option<String>, bool);

fn keys<'a>(waivers: impl IntoIterator<Item = &'a WaiverScope>) -> BTreeSet<Key> {
    waivers
        .into_iter()
        .map(|w| (w.rule.clone(), w.party.clone(), w.method.clone(), w.conditional))
        .collect()
}

const PER_METHOD: [&str; 3] =
    ["ack-cseq-matches-invite", "cancel-via-branch", "rack-without-known-invite"];

#[tokio::test(start_paused = true)]
async fn the_derived_waivers_are_the_hand_built_ones_narrowed_per_stray_method() {
    let h = Harness::new("callfuzz-waiver-parity");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let charlie = h.agent("charlie", "127.0.0.1:5080").await;
    let cells: Vec<_> =
        generator::cells().into_iter().filter(|c| generator::compatible(c).is_ok()).collect();
    let config = FuzzConfig {
        stray_pct: 40,
        reattempt_pct: 40,
        copy_pct: 20,
        origin_break_pct: 40,
        ..FuzzConfig::default()
    };
    let (mut narrowed, mut withheld, mut equal) = (0, 0, 0);
    for seed in 0..3000u64 {
        let cell = cells[(seed as usize * 7919) % cells.len()];
        let wrap = FuzzWrap {
            id: "fz_cell",
            inner: Arc::new(generator::probed_plan(&cell, default_binder())),
            policy: Policy {
                cancel_endings: Some(CANCEL_ENDINGS),
                callee_reliable: true,
                callee_roles: &["bob"],
            },
            config: FuzzConfig { run_seed: seed, ..config },
        };
        let token = format!("parity-{seed}");
        let env =
            CallEnv::for_functional(&alice, &bob, Some(&charlie), bob.addr(), "X-Test", &token);
        let call = wrap.build(&env).expect("the cell builds");
        let old = keys(&call.waivers);
        let derived = keys(&call.actors.iter().flat_map(ActorSpec::waivers).collect::<Vec<_>>());
        let wider: Vec<_> = derived.difference(&old).collect();
        assert!(wider.is_empty(), "seed {seed} {cell:?}: wider {wider:?}");
        let dropped: Vec<_> = old.difference(&derived).collect();
        for d in &dropped {
            let desc = drawn().lock().expect("registry")[&token].desc.clone();
            let gone = !derived.iter().any(|k| (&k.1, &k.2) == (&d.1, &d.2));
            let ok = PER_METHOD.contains(&d.0.as_str()) || gone;
            assert!(ok, "seed {seed} {desc}: dropped {d:?}");
        }
        narrowed += usize::from(!dropped.is_empty());
        withheld += usize::from(old.iter().any(|k| k.0 == "no-ack-to-dialog-creating-2xx"));
        equal += usize::from(dropped.is_empty() && !old.is_empty());
    }
    assert!(narrowed > 100 && withheld > 0 && equal > 100, "{narrowed} {withheld} {equal}");
    h.finish().await;
}
