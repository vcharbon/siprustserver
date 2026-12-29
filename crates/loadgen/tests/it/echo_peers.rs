//! A run whose parties are echo peers: what they repeat is their own.

use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::settle_until;
use loadgen::{CallTuning, Driver, Reporter, ReporterCfg, ResultClass};

use crate::fake_rig::{cfg, mix, setup_fake};

/// Every party an echo peer (`NetFaults::echo_rate` at 1), the caller sends
/// its re-INVITE again on each final to it, past its ACK of the first: its own
/// declared deviation, so every call, audited, classes `ok`.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn an_echo_peers_repeats_are_charged_to_no_call() {
    let (_h, b2bua, core, transport) = setup_fake(7770).await;
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 3, background_record_every: 1 }));
    let mut c = cfg(b2bua.addr, 10.0, 1, 16, 0xEC40);
    let faults = loadgen::mux::NetFaults { echo_rate: 1.0, ..Default::default() };
    c.call.reinvite_gap = Duration::from_secs(1);
    c.default_tuning = CallTuning { retransmit: true, faults, ..CallTuning::default() };
    let driver = Driver::new(c, vec![mix("reinvite", 1.0)], reporter.clone(), transport);
    driver.run().await;

    let total = reporter.total_calls();
    assert!(total >= 5, "governor under-delivered on virtual time: {total}");
    let ok = reporter.count("reinvite", &ResultClass::Ok);
    assert_eq!(ok, total, "{}", reporter.render_prometheus());
    settle_until(|| core.registry_size() == 0).await;
}
