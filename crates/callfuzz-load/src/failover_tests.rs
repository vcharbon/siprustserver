use callshapes::failover::FAILOVER_ON;
use e2e_model::ScenarioInputs;
use scenario_harness::Harness;

use super::*;

/// Two runs of one seed draw the same calls, and the call placed again by its
/// seed is the one of the run.
#[tokio::test(start_paused = true)]
async fn a_run_draws_the_calls_of_its_seed_and_a_seed_replays_its_own() {
    let h = Harness::new("failovers");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob2 = h.agent("bob2", "127.0.0.1:5090").await;
    let drawn = |run: &str, config: FuzzConfig, count: usize| -> Vec<String> {
        let shape = Failovers::new(&FAILOVER_ON, config).unwrap();
        let calls = (0..count).map(|nth| {
            let token = format!("{run}-{nth}");
            assert_eq!(shape.coming(&token), shape.coming(&token), "asked for twice");
            let env =
                CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", token.clone())
                    .with_bob2(&bob2);
            shape.build(&env).expect("the call builds");
            callfuzz::drawn().lock().unwrap()[&token].desc.clone()
        });
        calls.collect()
    };
    let config = FuzzConfig::default();
    let run = drawn("a", config, 20);
    assert_eq!(run, drawn("b", config, 20));
    assert!(run.iter().all(|desc| desc.starts_with("1st=")), "{run:?}");
    let seed = Failovers::new(&FAILOVER_ON, config).unwrap().seed_at(7);
    let alone = drawn("c", FuzzConfig { call_seed: Some(seed), ..config }, 1);
    assert_eq!(alone, run[7..8]);
    h.finish().await;
}

/// The first destination is reached at the callee address by its name, the
/// second by its address alone; the shape loads.
#[test]
fn the_shape_binds_both_destinations() {
    let shape = Failovers::new(&FAILOVER_ON, FuzzConfig::default()).unwrap();
    let descriptor = super::shape().load_shared(std::sync::Arc::new(shape));
    let legs = descriptor.callee_legs().iter().map(|leg| (leg.role, leg.ruri_prefixes.len()));
    assert_eq!(legs.collect::<Vec<_>>(), [("bob", 1), ("bob2", 0)]);
    let mut registry = e2e_model::ShapeRegistry::empty();
    registry.register(descriptor);
    assert!(registry.load_scenario(FAILOVER_ID, &ScenarioInputs::default()).is_some());
}
