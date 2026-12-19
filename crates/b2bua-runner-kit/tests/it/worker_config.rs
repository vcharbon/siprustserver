//! The worker's configuration an environment states: read through a lookup,
//! not the process's environment, and yielded without a socket bound; the
//! configuration the bind gives the worker is that one. Addresses are RFC
//! 5737's and the loopback.

use b2bua_runner_kit::RunnerEnv;

/// An environment stating a standalone worker at `advertise`, its listen
/// address `listen`, and a keepalive no default states.
fn stated(advertise: &str, listen: &str) -> impl Fn(&str) -> Option<String> {
    let (advertise, listen) = (advertise.to_string(), listen.to_string());
    move |name| match name {
        "B2BUA_ADVERTISE" => Some(advertise.clone()),
        "B2BUA_MODE" => Some("standalone".to_string()),
        "B2BUA_LISTEN" => Some(listen.clone()),
        "B2BUA_METRICS" => Some("127.0.0.1:0".to_string()),
        "B2BUA_KEEPALIVE_SEC" => Some("45".to_string()),
        _ => None,
    }
}

#[test]
fn an_environment_a_lookup_states_configures_the_worker_with_nothing_bound() {
    let env = RunnerEnv::from_lookup(stated("192.0.2.10:5070", "192.0.2.10:5070"));
    let env = env.unwrap_or_else(|refusal| panic!("{refusal}"));
    let config = env.worker_config().unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(config.keepalive_interval_sec, 45);
    assert_eq!((config.sip_local_ip.as_str(), config.sip_local_port), ("192.0.2.10", 5070));
    assert!(config.homes.is_empty(), "one home, unnamed");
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
