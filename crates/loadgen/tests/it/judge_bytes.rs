//! The heap bytes a load call's judge state holds, by shape: the driver runs
//! unsampled calls through an in-process SUT on the simulated network under a
//! paused clock, with outcome records on as a real run has them, and reads
//! each call's judge state once its traffic is over. A short call, and a
//! call held 1200 s over which the SUT's keepalive OPTIONS reach both legs.
//!
//! A measurement, not a budget: it prints the mean and max bytes per shape,
//! the mean per structure, and the SUT's OPTIONS per leg, and asserts only
//! that every call ended in its usual class and was measured. Run it:
//! `cargo nextest run --workspace -E 'package(=loadgen) & binary(it)' --run-ignored only judge_bytes:: --no-capture`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::settle_until;
use loadgen::outcome::OutcomeSink;
use loadgen::{Driver, Reporter, ReporterCfg, ResultClass};
use scenario_harness::Harness;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

use crate::fake_rig::{cfg, mix, setup_fake};

/// How many OPTIONS the SUT at `sut` sent to each of `to`.
fn options_to(h: &Harness, sut: SocketAddr, to: &[SocketAddr]) -> Vec<usize> {
    let options: Vec<SocketAddr> = h
        .wire_entries()
        .iter()
        .filter(|e| e.from == sut)
        .filter(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Request(r)) => r.method() == Method::Options,
            _ => false,
        })
        .map(|e| e.to)
        .collect();
    to.iter().map(|a| options.iter().filter(|o| *o == a).count()).collect()
}

/// About `calls` unsampled calls of `shape`, each held `hold`, placed over
/// one second on a fresh rig at `base`, run to their release.
async fn run(shape: &'static str, base: u16, calls: u64, hold: Duration) {
    let (h, b2bua, core, transport) = setup_fake(base).await;
    let (caller, callee) = (transport.uac_addr, transport.uas_addr);
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 0 }));
    let file = std::env::temp_dir()
        .join(format!("loadgen-judge-bytes-{shape}-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let sink = Arc::new(OutcomeSink::new("run-1", "loadgen", "main", &file, None).unwrap());
    let mut c = cfg(b2bua.addr, calls as f64, 1, 64, 0xB17E5);
    c.call.long_hold = hold;
    let driver = Driver::new(c, vec![mix(shape, 1.0)], reporter.clone(), transport)
        .with_outcomes(sink.clone());
    driver.run().await;
    sink.close();
    let _ = std::fs::remove_file(&file);
    settle_until(|| core.registry_size() == 0).await;
    h.advance(Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    let ok = reporter.count(shape, &ResultClass::Ok);
    assert_eq!(ok, reporter.total_calls(), "{shape}: {}", reporter.render_prometheus());
    let judged = reporter.judge_tally(shape);
    assert_eq!(judged.calls, reporter.total_calls(), "{shape}: every call measured");
    let options = options_to(&h, b2bua.addr, &[caller, callee]);
    let per_call = |n: u64| n / judged.calls.max(1);
    let parts: Vec<String> =
        judged.sum.parts().iter().map(|(part, n)| format!("{part} {}", per_call(*n))).collect();
    println!(
        "judge-bytes {shape}: mean {:.0} max {} bytes/call ({}) over {} calls; \
         SUT OPTIONS to caller/callee {options:?}",
        judged.mean(),
        judged.max,
        parts.join(", "),
        judged.calls,
    );
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn judge_bytes_per_call() {
    run("basic_call", 7700, 50, Duration::from_millis(120)).await;
    run("long_call", 7710, 5, Duration::from_secs(1200)).await;
}
