//! A turn of the transaction layer of the health probe, or of the dead notifier,
//! that panics is contained there: the proxy's metrics count it.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Mutex;

use shared_loop::AbortOnDrop;
use sip_net::types::BindUdpOpts;
use sip_net::SignalingNetwork;
use sip_net_testkit::{Fate, SendFate, SimulatedSignalingNetwork};
use sip_proxy::load_observer::LoadObserverConfig;
use sip_proxy::registry::simulated::SimulatedWorkerRegistry;
use sip_proxy::registry::{WorkerEntry, WorkerHealth};

use super::tests::shared;
use super::*;

const PROBE: &str = "127.0.0.1:5099";
const NOTICE: &str = "127.0.0.1:5098";

/// The first OPTIONS of each sender panics as it is sent.
fn first_options_of_each_panics() -> SendFate {
    let senders: Mutex<HashSet<SocketAddr>> = Mutex::default();
    Arc::new(move |src, _dst, raw| {
        let first = raw.starts_with(b"OPTIONS") && senders.lock().unwrap().insert(src);
        assert!(!first, "probe: a send that panics");
        Fate::Deliver
    })
}

#[tokio::test(start_paused = true)]
async fn a_turn_that_panics_under_the_probe_and_under_the_notifier_is_counted() {
    let worker = |id: &str, port| WorkerEntry::alive(id, ProxyAddr::new("127.0.0.1", port));
    let pool = SimulatedWorkerRegistry::new(vec![worker("w0", 5070), worker("w1", 5071)]);
    let shared = SharedRouting { registry: Arc::new(pool.clone()), ..shared() };
    let net = SimulatedSignalingNetwork::new(1).with_send_fate(first_options_of_each_panics());
    let bind = |at: &str| net.bind_udp(BindUdpOpts::new(at.parse().unwrap(), 64));
    let probe = shared.health_probe(
        bind(PROBE).await.unwrap(),
        pool.control(),
        Arc::new(WorkerLoadObserver::new(LoadObserverConfig::default())),
        HealthProbeConfig::default(),
    );
    let key = SigningKey::new(&[3; 32]).expect("a key");
    let health = shared.health(probe, bind(NOTICE).await.unwrap(), Some(key));
    let _health = AbortOnDrop(tokio::spawn(health));
    tokio::time::sleep(Duration::from_millis(20)).await;
    pool.set_health("w0", WorkerHealth::Dead);
    tokio::time::sleep(Duration::from_millis(20)).await;

    let text = shared.metrics.prometheus_text();
    let counted = text.lines().find(|line| line.starts_with("sip_proxy_txn_turn_panics_total"));
    assert_eq!(counted, Some("sip_proxy_txn_turn_panics_total 2"));
}
