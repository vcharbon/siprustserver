//! The worker's configuration an environment states: read through a lookup,
//! not the process's environment, and yielded without a socket bound; the
//! configuration the bind gives the worker is that one, and what the bind
//! and the spawn refuse of it is refused with nothing bound. Addresses are
//! RFC 5737's and the loopback.

use std::sync::Arc;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_runner_kit::{ConfigCheck, FurtherHome, RunnerEnv};

/// An environment stating a standalone worker at `advertise`, its listen
/// address `listen`, and a keepalive no default states.
fn stated(advertise: &str, listen: &str) -> impl Fn(&str) -> Option<String> {
    let (advertise, listen) = (advertise.to_string(), listen.to_string());
    move |name| match name {
        "B2BUA_ADVERTISE" => Some(advertise.clone()),
        "B2BUA_MODE" => Some("standalone".to_string()),
        "B2BUA_LISTEN" => Some(listen.clone()),
        "B2BUA_METRICS" => Some("127.0.0.1:0".to_string()),
        "B2BUA_KEEPALIVE_SEC" => Some("450".to_string()),
        _ => None,
    }
}

#[test]
fn an_environment_a_lookup_states_configures_the_worker_with_nothing_bound() {
    let env = RunnerEnv::from_lookup(stated("192.0.2.10:5070", "192.0.2.10:5070"));
    let env = env.unwrap_or_else(|refusal| panic!("{refusal}"));
    let config = env.worker_config().unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(config.keepalive_interval_sec, 450);
    assert_eq!((config.sip_local_ip.as_str(), config.sip_local_port), ("192.0.2.10", 5070));
    assert!(config.homes.is_empty(), "one home, unnamed");
}

/// The environment of [`stated`] at 192.0.2.10:5070 with `name` set to
/// `value`.
fn stated_and(name: &'static str, value: &'static str) -> RunnerEnv {
    let base = stated("192.0.2.10:5070", "192.0.2.10:5070");
    let env = RunnerEnv::from_lookup(
        move |key| if key == name { Some(value.to_string()) } else { base(key) },
    );
    env.unwrap_or_else(|refusal| panic!("{refusal}"))
}

/// The refusal of `env` with nothing bound, its own configuration the
/// worker's.
fn refused_unbound(env: &RunnerEnv) -> String {
    let config = env.worker_config().unwrap_or_else(|refusal| panic!("{refusal}"));
    env.refusal_unbound(&config).err().unwrap_or_else(|| panic!("the environment was taken"))
}

#[test]
fn an_environment_the_start_takes_is_refused_nothing_unbound() {
    let env = stated_and("B2BUA_CALL_CAP", "8");
    let config = env.worker_config().unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(env.refusal_unbound(&config), Ok(()));
}

#[test]
fn a_worker_with_no_call_slot_is_refused_with_nothing_bound() {
    let refused = refused_unbound(&stated_and("B2BUA_CALL_CAP", "0"));
    assert!(refused.contains("B2BUA_CALL_CAP=0: a worker with no handler or no call slot"));
}

/// An idle router stamps its pulse every 250 ms, with no traffic and no backup.
#[test]
fn a_standalone_worker_whose_stall_threshold_an_idle_router_nears_is_refused() {
    let refused = refused_unbound(&stated_and("B2BUA_LOOP_STALL_MS", "1000"));
    let named = "invalid configuration: B2BUA_LOOP_STALL_MS=1000 must exceed 1000, ";
    assert!(refused.starts_with(named), "{refused}");
    let above = stated_and("B2BUA_LOOP_STALL_MS", "1001");
    let config = above.worker_config().unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(above.refusal_unbound(&config), Ok(()));
}

/// Its own queue is a home's that takes connections, and holds a burst.
#[test]
fn a_home_states_a_queue_of_its_own_for_connections_alone() {
    use sip_message::Transport;
    let refusal = |over: Transport, queue_max: usize| {
        let mut env = stated_and("B2BUA_CALL_CAP", "8");
        env.first_home = Some("a".to_string());
        let at = "198.51.100.10:5060".parse().unwrap_or_else(|e| panic!("{e}"));
        let further = FurtherHome::new("b", at, over);
        env.further_homes = vec![FurtherHome { queue_max: Some(queue_max), ..further }];
        let config = env.worker_config().unwrap_or_else(|refusal| panic!("{refusal}"));
        env.refusal_unbound(&config).err()
    };
    assert_eq!(refusal(Transport::Tls, 256), None);
    let small = refusal(Transport::Tls, 255);
    assert!(small.is_some_and(|why| why.contains("home \"b\" states a queue of 255 < 256")));
    let datagrams = refusal(Transport::Udp, 256);
    assert!(datagrams.is_some_and(|why| why.contains("home \"b\" is over UDP")));
}

#[tokio::test]
async fn the_bind_refuses_what_is_refused_with_nothing_bound() {
    let metrics = refused_unbound(&stated_and("B2BUA_METRICS", "nonsense"));
    assert!(metrics.starts_with("cannot resolve \"nonsense\": "), "{metrics}");
    let bound = stated_and("B2BUA_METRICS", "nonsense").bind("worker-config").await.err();
    assert_eq!(bound, Some(metrics));
    let mut homes = stated_and("B2BUA_LISTEN", "0.0.0.0:5070");
    homes.first_home = Some("a".to_string());
    let address = "198.51.100.10:5060".parse().unwrap_or_else(|e| panic!("{e}"));
    homes.further_homes = vec![FurtherHome::new("b", address, sip_message::Transport::Udp)];
    let wildcard = refused_unbound(&homes);
    assert!(wildcard.starts_with("B2BUA_LISTEN=0.0.0.0:5070 is a wildcard"), "{wildcard}");
    assert_eq!(homes.refusal_at_bind(), Err(wildcard.clone()), "the bind's part alone");
    assert_eq!(homes.bind("worker-config").await.err(), Some(wildcard));
}

#[tokio::test]
async fn the_bind_configures_the_worker_as_its_environment_states_it() {
    let read = || {
        let env = RunnerEnv::from_lookup(stated("127.0.0.1:5070", "127.0.0.1:0"));
        env.unwrap_or_else(|refusal| panic!("{refusal}"))
    };
    let stated = read().worker_config().unwrap_or_else(|refusal| panic!("{refusal}"));
    let base = read().bind("worker-config").await.unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(format!("{:?}", base.config), format!("{stated:?}"));
}

/// The stall threshold unset, 10000, under a stated catch-up and sync cap.
#[tokio::test]
async fn a_replicating_worker_whose_stall_threshold_a_router_turn_may_wait_out_does_not_start() {
    let stated = |name: &str| match name {
        "B2BUA_MODE" => Some("proxied".to_string()),
        "B2BUA_OUTBOUND_PROXY" => Some("192.0.2.20:5060".to_string()),
        "B2BUA_CONTACT_ADDRESS" => Some("198.51.100.1:5060".to_string()),
        "B2BUA_CLUSTER_KEY" => Some("00".repeat(32)),
        "B2BUA_REPL" => Some("on".to_string()),
        "B2BUA_REPL_LISTEN" => Some("127.0.0.1:0".to_string()),
        "B2BUA_PEERS" => Some("w1@127.0.0.1".to_string()),
        "B2BUA_THAW_CATCHUP_MS" => Some("5000".to_string()),
        "B2BUA_REPL_SYNC_CAP_MS" => Some("150".to_string()),
        _ => stated("127.0.0.1:5070", "127.0.0.1:0")(name),
    };
    let env = RunnerEnv::from_lookup(stated).unwrap_or_else(|refusal| panic!("{refusal}"));
    let base = env.bind("worker-config").await.unwrap_or_else(|refusal| panic!("{refusal}"));
    let engine = ScriptedDecisionEngine::builder().build();
    let mut deps = base.deps(Arc::new(engine), None).await;
    deps.replication =
        base.replication_setup_from_env().await.unwrap_or_else(|refusal| panic!("{refusal}"));
    let refused = base.spawn(deps, Vec::new(), ConfigCheck::new()).err();
    let refused = refused.unwrap_or_else(|| panic!("the worker started"));
    assert!(refused.starts_with("invalid configuration: B2BUA_LOOP_STALL_MS=10000 "), "{refused}");
    for stated in ["B2BUA_THAW_CATCHUP_MS=5000", "B2BUA_REPL_SYNC_CAP_MS=150"] {
        assert!(refused.contains(stated), "{stated} missing from: {refused}");
    }
}
