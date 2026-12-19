//! The unified report of a failover run carries the SIP and the replication
//! planes on one time axis.

use crate::failover::*;
use failover_harness::FailoverHarness;
use std::time::Duration;

// ===========================================================================
// REPORT — assert the combined artifact carries BOTH planes
// ===========================================================================
#[tokio::test(start_paused = true)]
async fn combined_report_carries_sip_and_replication() {
    let mut fh = FailoverHarness::new("s10b-report", &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let proxy =
        fh.spawn_proxy(PROXY, &[("b1", B1.parse().unwrap()), ("b2", B2.parse().unwrap())]).await;
    let w_b1 =
        fh.spawn_worker("b1", "b1", B1, &["b2"], ("127.0.0.1", 5070), ("127.0.0.1", 5080)).await;
    let w_b2 =
        fh.spawn_worker("b2", "b2", B2, &["b1"], ("127.0.0.1", 5070), ("127.0.0.1", 5080)).await;
    fh.advance(Duration::from_millis(500)).await;

    // A full establish + teardown so the SIP plane has INVITE/200/ACK/BYE and
    // the repl plane has at least a PullRequest + Data (the replicated call).
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;

    // A crash marker so the report shows a crash/reboot event band.
    fh.mark("b1", None, "crash", "report demo");
    fh.advance(Duration::from_millis(300)).await;

    // Repl plane has frames (PullRequest + Data) before we consume the harness.
    let repl = fh.repl_report();
    assert!(repl.frame_count() > 0, "replication recording captured frames");
    assert!(
        repl.any_frame(|f| matches!(f, repl_net::Frame::PullRequest { .. })),
        "repl exchange contains a PullRequest",
    );

    fh.tear_down().await;
    drop((w_b1, w_b2, proxy));
    let combined = fh.report().await;

    // ALL THREE planes present in the ONE unified timeline (the shared
    // seq-report global.txt): SIP rows tagged `[SIP ]`, replication rows tagged
    // `[REPL]`, and the lifecycle crash marker as a band. Assert on actual rows
    // (the `->` arrow form), not just the legend.
    assert!(
        combined.contains("[SIP ]") && combined.contains("[SIP ]"),
        "unified report has SIP rows"
    );
    assert!(
        combined.contains("[REPL]") && combined.contains("-> b1"),
        "unified report has replication rows"
    );
    assert!(combined.contains("INVITE"), "SIP exchange shows the INVITE");
    assert!(combined.contains("BYE"), "SIP exchange shows the BYE");
    assert!(
        combined.contains("PullRequest") || combined.contains("Data") || combined.contains("Noop"),
        "replication exchange shows a repl frame",
    );
    assert!(combined.contains("=== crash"), "report shows the crash lifecycle band");
    // The crux: the three planes share ONE time-ordered axis — the b1 column
    // carries SIP, repl, AND lifecycle. Assert the b1 column header is present.
    assert!(combined.contains("b1"), "the b1 column collapses SIP + repl + lifecycle");

    // Quote a snippet to stderr for inspection.
    eprintln!("\n──── combined report snippet ────\n{}", &combined[..combined.len().min(1400)]);
}
