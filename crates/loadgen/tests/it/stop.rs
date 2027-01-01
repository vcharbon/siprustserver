//! The stop of a run: no further call, each call in flight ended by the
//! generator's own CANCEL or BYE, and the run finished within
//! [`loadgen::STOP_BOUND`] whatever the system under test answers.

use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::settle_until;
use callfuzz::out::read_log;
use loadgen::outcome::{MessageLog, OutcomeSink};
use loadgen::{CallTuning, Driver, Reporter, ReporterCfg, STOP_BOUND};
use serde_json::Value;

use crate::fake_rig::{addr, cfg, mix, setup_fake};

/// What one stopped run left: its records, the first line of each request its
/// caller sent, by call, and how long it ran on after its stop.
struct Stopped {
    records: Vec<Value>,
    sent: Vec<Vec<String>>,
    after: Duration,
}

/// An hour of calls at 2 cps toward `via`, or the rig's own system where
/// `None`, each talking `talk` once answered after `ring`, stopped at 2.2 s.
async fn stopped_run(base: u16, via: Option<u16>, ring: Duration, talk: Duration) -> Stopped {
    let (h, b2bua, core, transport) = setup_fake(base).await;
    let dir = std::env::temp_dir().join(format!("loadgen-stop-{base}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (records_file, messages_file) = (dir.join("records.jsonl"), dir.join("messages.jsonl"));
    let log = MessageLog::whole(MessageLog::open(&messages_file).unwrap());
    let sink = OutcomeSink::new("run-1", "loadgen", "main", &records_file, None).unwrap();
    let sink = Arc::new(sink.with_message_log(log));
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 1 }));
    let mut c = cfg(via.map_or(b2bua.addr, addr), 2.0, 3600, 64, 0x570B);
    c.call.ring_delay = ring;
    c.call.talk_time = talk;
    c.default_tuning = CallTuning { retransmit: true, ..CallTuning::default() };
    let driver = Driver::new(c, vec![mix("basic_call", 1.0)], reporter, transport)
        .with_outcomes(sink.clone());
    let stop = driver.stop_handle();
    let at = Duration::from_millis(2200);
    tokio::spawn(async move {
        tokio::time::sleep(at).await;
        stop.stop();
    });
    let started = tokio::time::Instant::now();
    driver.run().await;
    let after = started.elapsed() - at;
    sink.close();
    let read = |f: &std::path::Path| std::fs::read_to_string(f).unwrap_or_default();
    let records =
        read(&records_file).lines().map(|l| serde_json::from_str(l).unwrap()).collect::<Vec<_>>();
    let logged = read_log(read(&messages_file).as_bytes()).expect("the log reads back");
    let caller = addr(base);
    let sent = logged
        .calls
        .values()
        .map(|datagrams| {
            let own =
                datagrams.iter().filter(|d| d.src == caller && !d.raw.starts_with(b"SIP/2.0"));
            own.map(|d| String::from_utf8_lossy(&d.raw).split(' ').next().unwrap().to_string())
                .collect()
        })
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    settle_until(|| core.registry_size() == 0).await;
    h.advance(Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    Stopped { records, sent, after }
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_stopped_run_hangs_up_its_answered_calls() {
    let hour = Duration::from_secs(3600);
    let run = stopped_run(8300, None, Duration::ZERO, hour).await;
    assert!(run.after < Duration::from_secs(2), "ended {:?} after its stop", run.after);
    assert_eq!(run.sent.len(), 5, "no call is placed past the stop");
    assert_eq!(run.records.len(), 5, "each placed call is recorded");
    for sent in &run.sent {
        assert_eq!(sent, &["INVITE", "ACK", "BYE"], "{sent:?}");
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_stopped_run_cancels_its_ringing_calls() {
    let run = stopped_run(8310, None, Duration::from_secs(20), Duration::ZERO).await;
    assert!(run.after < Duration::from_secs(2), "ended {:?} after its stop", run.after);
    assert_eq!(run.sent.len(), 5, "no call is placed past the stop");
    for sent in &run.sent {
        assert_eq!(sent, &["INVITE", "CANCEL", "ACK"], "{sent:?}");
    }
}

/// Nothing answers at the target: no provisional, so no CANCEL (RFC 3261
/// §9.1), and the INVITEs' Timer B outlives the run.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_stopped_run_ends_within_its_bound_against_a_silent_system() {
    let run = stopped_run(8320, Some(8329), Duration::ZERO, Duration::ZERO).await;
    assert_eq!(
        run.after,
        STOP_BOUND - Duration::from_secs(1),
        "the failed calls' releases are cut"
    );
    assert_eq!(run.records.len(), 5, "each placed call is recorded");
    assert_eq!(run.sent.len(), 5, "no call is placed past the stop");
    for sent in &run.sent {
        assert!(sent.iter().all(|method| method == "INVITE"), "{sent:?}");
    }
}
