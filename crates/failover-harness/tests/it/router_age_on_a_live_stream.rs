//! **A wedged router's age reaches its backup over a stream that keeps
//! talking.** An answered call's primary takes the caller's re-INVITE into a
//! router turn that does not end for [`WEDGE`]; its replication stream keeps
//! sending its idle `Noop`s all along, each stating how long ago the router
//! last turned. The backup hears the stream and reads that age grow past most
//! of the wedge; it acts on nothing it reads (carried and exposed only).
//!
//! Timing axes: the wedge starts on the re-INVITE's turn and ends before the
//! proxy's probe could read the primary dead (two probe rounds); nothing is
//! pending at the backup but the call's copy; no copy is taken over, so none
//! sheds. Once the turn ends the re-INVITE is answered end to end, the age
//! falls back under one tick, and the call ends with one CDR.

use std::time::Duration;

use b2bua_harness::Pace;
use failover_harness::{assert_call_fully_released, total_cdrs_for, FailoverHarness};
use sip_message::generators::InDialogMethod;
use tokio::time::Instant;

use crate::inflight_resend::{REANSWER, REOFFER};
use crate::new_call_acceptance::{answered, bring_up, call_ref_of, caller_hangs_up, drain};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// How long the primary's router stays in the re-INVITE's turn.
const WEDGE: Duration = Duration::from_secs(3);
/// The step the cell advances the clock by while the router is wedged.
const STEP: Duration = Duration::from_millis(100);

#[tokio::test(start_paused = true)]
async fn a_wedged_routers_age_reaches_its_backup_over_a_stream_that_keeps_talking() {
    let name = "router-age-on-a-live-stream";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let c = bring_up(&mut fh).await;
    let (mut dialog, _bob_dialog, (pri, bak)) = answered(&fh, &alice, &bob, &c.proxy).await;
    let call_ref = call_ref_of(&fh, c.node(&bak), &pri).await;
    let takeovers = c.takeovers();
    let fresh = c.node(&bak).peer_router_age(&pri).expect("the backup heard a Noop");
    assert!(fresh < Duration::from_secs(1), "an idle router ticks: {fresh:?}");

    fh.mark(&pri, None, "wedge", "the primary's router stays in one turn");
    let pace = fh.turn_points().router_pace().clone();
    pace.set(&pri, Pace::Frozen);
    let mut round = dialog.request(InDialogMethod::Invite, Some(REOFFER)).await;
    let wedged_at = Instant::now();
    while Instant::now() < wedged_at + WEDGE {
        fh.advance(STEP).await;
    }
    let read = c.node(&bak).peer_router_age(&pri).expect("the backup heard a Noop");
    assert!(read > WEDGE - Duration::from_secs(1), "the age grew with the wedge: {read:?}");
    assert!(c.node(&bak).heard_from_since(&pri, wedged_at), "the stream kept talking");
    assert_eq!(c.takeovers(), takeovers, "the backup acted on nothing it read");

    pace.set(&pri, Pace::Free);
    let mut at_bob = bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    at_bob.respond(200, "OK").with_sdp(REANSWER).await;
    round.expect(200).await;
    dialog.ack(None).await;
    bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    fh.advance(Duration::from_secs(1)).await;
    let after = c.node(&bak).peer_router_age(&pri).expect("the backup heard a Noop");
    assert!(after < Duration::from_secs(1), "the router turns again: {after:?}");

    caller_hangs_up(&mut dialog, &bob).await;
    drain(&fh, &c).await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(c.takeovers(), takeovers, "no call was taken over");
    assert_eq!(total_cdrs_for(&c.nodes(), &call_ref), 1, "one CDR");
    assert_call_fully_released(&c.nodes(), &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
}
