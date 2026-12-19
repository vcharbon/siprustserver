use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;

/// A cell waiting on a key wakes once another releases its keys, long
/// before its own bound.
#[test]
fn a_waiting_cell_wakes_on_a_release() {
    let turns = Arc::new(Turns::default());
    let seen = turns.seen();
    let releaser = {
        let turns = turns.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            turns.passed();
        })
    };
    let started = Instant::now();
    turns.wait(seen, Duration::from_secs(30));
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    assert_eq!(turns.seen(), seen + 1);
    releaser.join().unwrap();
}

/// A release already past when the cell comes to wait wakes it at once; a
/// cell nobody releases for waits its bound out.
#[test]
fn a_release_before_the_wait_is_not_missed_and_a_wait_ends_at_its_bound() {
    let turns = Turns::default();
    let seen = turns.seen();
    turns.passed();
    let started = Instant::now();
    turns.wait(seen, Duration::from_secs(30));
    assert!(started.elapsed() < Duration::from_secs(10));

    let started = Instant::now();
    turns.wait(turns.seen(), Duration::from_millis(100));
    assert!(started.elapsed() >= Duration::from_millis(100));
}

/// A case whose caller binds at a fixed called address the lane's cells
/// share is refused before it binds, naming the endpoint and why; the same
/// case with its caller elsewhere and its called party there is not.
#[test]
fn a_case_placing_a_call_from_a_fixed_called_address_is_refused_up_front() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let spec: CorrelationSpec = serde_json::from_value(serde_json::json!({
        "strategy": "to-user", "addresses": ["127.0.0.1:0"]
    }))
    .unwrap();
    let multiplexed = rt.block_on(Multiplexed::stand(&spec, Duration::from_secs(1))).unwrap();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cells/alice-calls-bob/scenario.json");
    let case_with_caller_at = |caller: &str| {
        let addresses = std::collections::BTreeMap::from([
            ("caller".to_string(), caller.to_string()),
            ("callee".to_string(), "127.0.0.1:0".to_string()),
        ]);
        Case::load(&fixture, false, &addresses).unwrap()
    };

    let refused = multiplexed.refusal(&case_with_caller_at("127.0.0.1:0")).map(|f| f.to_string());
    let refused = refused.expect("a refusal");
    assert!(refused.contains("endpoint caller binds at 127.0.0.1:0"), "{refused}");
    assert!(refused.contains("callers and called parties"), "{refused}");
    assert!(multiplexed.refusal(&case_with_caller_at("127.0.0.2:0")).is_none());
}

#[test]
fn a_datagram_reaching_no_cell_is_stated_with_its_key() {
    let invite = b"INVITE sip:5550100@192.0.2.20 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\r\n\
        Call-ID: late@192.0.2.1\r\nFrom: <sip:5550199@192.0.2.1>;tag=a\r\nTo: <sip:5550100@192.0.2.20>\r\n\
        CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        uncorrelated(&Correlation::ruri_user(), "unknown_token", invite),
        "replay batch: correlated to no cell (unknown_token), key 5550100: \
         INVITE sip:5550100@192.0.2.20 SIP/2.0, Call-ID late@192.0.2.1"
    );
    assert!(uncorrelated(&Correlation::header("X-Case"), "no_header", invite).contains("key none"));
}
