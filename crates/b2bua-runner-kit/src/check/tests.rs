//! The accept bounds' clauses (ADR-0045 item 5) are refused together in one
//! message naming every variable involved; a start bound and a sync cap that
//! do not fit the setup budget together are refused (ADR-0070); the loop
//! thresholds stand whatever the call-control timeout (ADR-0033 §4).

use std::time::Duration;

use b2bua::repl::{PullerConfig, ServeConfig, WritePath};
use b2bua::B2buaConfig;

use super::ConfigCheck;
use crate::RunnerEnv;

/// No turn of a worker loop waits on a decision (ADR-0033 §4).
#[test]
fn a_call_control_timeout_past_the_loop_thresholds_moves_neither_and_is_accepted() {
    let env = RunnerEnv::from_lookup(|key| {
        let stated = match key {
            "B2BUA_ADVERTISE" => "192.0.2.10:5070",
            "B2BUA_MODE" => "standalone",
            "B2BUA_CALL_CONTROL_TIMEOUT_MS" => "20000",
            "B2BUA_DRAIN_GRACE_MS" => "30000",
            _ => return None,
        };
        Some(stated.to_string())
    })
    .expect("the environment reads");
    let thresholds = (env.loop_stall.as_millis(), env.loop_exit.as_millis());
    assert_eq!(thresholds, (10_000, 15_000));

    let config = B2buaConfig { call_control_timeout_ms: 20_000, ..B2buaConfig::default() };
    let mut check = ConfigCheck::new();
    check.of_worker(&env, &config);
    assert_eq!(check.into_result(), Ok(()));
}

#[test]
fn a_start_bound_and_sync_cap_past_the_setup_budget_are_refused() {
    let write_path = WritePath::default();
    let mut check = ConfigCheck::new();
    check.start_and_sync_fit_the_budget(&B2buaConfig::default(), &write_path);
    assert!(check.into_result().is_ok(), "4000 + 100 ms fit the 5000 ms budget");

    let config = B2buaConfig { call_start_bound_ms: 4_900, ..B2buaConfig::default() };
    let mut check = ConfigCheck::new();
    check.start_and_sync_fit_the_budget(&config, &write_path);
    let refusal = check.into_result().expect_err("4900 + 100 ms do not fit 5000 ms");
    for named in [
        "B2BUA_CALL_START_BOUND_MS=4900",
        "B2BUA_REPL_SYNC_CAP_MS=100",
        "B2BUA_CALL_CONTROL_TIMEOUT_MS=5000",
    ] {
        assert!(refusal.contains(named), "{named} missing from: {refusal}");
    }
}

#[test]
fn a_drain_floor_under_its_accept_window_and_a_grace_under_the_window_and_a_decision_are_refused() {
    let defaults = crate::drain_env::drain_from_lookup(|_| None).unwrap();
    let decision = B2buaConfig::default().call_control_timeout();
    let mut check = ConfigCheck::new();
    check.drain_window_fits(&defaults, decision);
    assert!(check.into_result().is_ok(), "the defaults hold: 2600 ≤ 2600, 2600 + 5000 ≤ 8000");

    let drain = b2bua::drain::DrainBounds {
        floor: Duration::from_millis(2_599),
        grace: Duration::from_millis(7_599),
        ..defaults
    };
    let mut check = ConfigCheck::new();
    check.drain_window_fits(&drain, decision);
    let refusal = check.into_result().expect_err("both relations are broken");
    for named in [
        "2 violations",
        "B2BUA_DRAIN_MIN_MS=2599",
        "B2BUA_DRAIN_ACCEPT_MS=2600",
        "B2BUA_DRAIN_GRACE_MS=7599",
        "B2BUA_CALL_CONTROL_TIMEOUT_MS=5000",
    ] {
        assert!(refusal.contains(named), "{named} missing from: {refusal}");
    }
}

#[test]
fn an_open_timeout_under_the_idle_timeout_and_a_cap_under_four_are_named_in_one_refusal() {
    let puller = PullerConfig { idle_timeout_ms: 3000, ..PullerConfig::default() };
    let serve = ServeConfig {
        open_timeout: Duration::from_millis(2500),
        max_connections: 3,
        ..ServeConfig::default()
    };
    let mut check = ConfigCheck::new();
    check.accept_bounds(&serve, &puller);
    let refusal = check.into_result().expect_err("both clauses are broken");
    for named in [
        "2 violations",
        "B2BUA_REPL_OPEN_TIMEOUT_MS=2500",
        "B2BUA_REPL_IDLE_TIMEOUT_MS=3000",
        "B2BUA_REPL_MAX_CONNECTIONS=3",
    ] {
        assert!(refusal.contains(named), "{named} missing from: {refusal}");
    }

    let mut check = ConfigCheck::new();
    let serve =
        ServeConfig { open_timeout: Duration::from_millis(3000), max_connections: 4, ..serve };
    check.accept_bounds(&serve, &puller);
    assert!(check.into_result().is_ok(), "the bounds at their floors hold");
}
