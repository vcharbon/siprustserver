//! **A turn past a per-call cap on a takeover copy fails as on its primary**
//! (ADR-0057 §2, §4). The caps read the record's collection lengths, which
//! the copy holds as its primary wrote them: the copy's turn on alice's INFO
//! trips the requests' cap as the primary's would, the INFO is answered 500,
//! and the copy's verdict tears the call down on the wire. The CDR is written
//! once, by the primary's reclaim. The counts of the call's window are in the
//! record too: the copy goes on from what the primary counted, and the window
//! is observed once over the two nodes, where the call ends.
//!
//! ```text
//!   alice ═ b1 ═ bob               (answered, replicated to b2)
//!   ✗ b1 killed, unannounced ✗
//!   alice ─INFO─▶ proxy ─▶ b2 (copy): turn past the cap → 500
//!   b2 ─BYE─▶ alice, b2 ─BYE─▶ bob; b1 reboots and reclaims: one CDR
//! ```

use std::time::Duration;

use b2bua::config::Cap;
use failover_harness::{FailoverHarness, ReplicatedB2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;

use crate::departure_support::{bring_up_reactive, placed};
use crate::inflight_resend::{
    kill_serving_node, reboot_and_reclaim, settle_to_one_cdr, split_mut, survivor_of, REPLICATE,
};

#[tokio::test(start_paused = true)]
async fn a_takeover_copy_past_a_cap_answers_500_and_byes_both_legs() {
    let name = "cap-trip-on-a-takeover-copy";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]).with_worker_tune(|c| {
        c.caps.requests = 0;
    });
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_reactive(&mut fh).await;

    let mut dialog = scenario_harness::callflow::establish(&alice, &bob, proxy.addr()).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(REPLICATE).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let hydrated = kill_serving_node(&mut fh, primary, survivor, &pri_ord, &proxy).await;

    let mut info = dialog.request(InDialogMethod::Info, None).await;
    info.expect(500).await;
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    assert_eq!(
        survivor.metrics().repl_takeover_hydrated_total(),
        hydrated + 1,
        "the INFO took the call over on the backup"
    );
    assert_eq!(survivor.metrics().cap_trips_of(Cap::Requests), 1, "the copy's turn tripped");
    assert_eq!(survivor.metrics().reaper_discharged_total(), 0, "the verdict's teardown ran");

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// Past the first rung of a 2xx's ladder (RFC 3261 §13.3.1.4: T1), short of
/// the second.
const PAST_A_RUNG: Duration = Duration::from_millis(700);

/// The windows `node` observed.
fn windows_observed(node: &ReplicatedB2buaSut) -> u64 {
    let text = node.metrics().prometheus_text();
    let count = text.lines().find_map(|l| l.strip_prefix("b2bua_call_window_messages_count "));
    count.and_then(|n| n.parse().ok()).expect("the histogram's count")
}

/// The limits of a call's window.
struct Limits {
    messages: u64,
    events: u64,
}

/// alice ACKs past the first rung of her 200, so the primary's record states
/// four messages and five events. Her INFO and its answer, the copy's first
/// two, take the call past the one of `limits` they are set for: `ended` calls
/// for its messages and for its events.
async fn a_copy_goes_on_from_its_primarys_count(name: &str, limits: Limits, ended: (u64, u64)) {
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]).with_worker_tune(move |c| {
        c.max_messages_per_call = limits.messages;
        c.max_events_per_call = limits.events;
    });
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_reactive(&mut fh).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr()).send().await;
    let mut ringing = bob.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    call.expect(180).await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    fh.advance(PAST_A_RUNG).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(REPLICATE).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    kill_serving_node(&mut fh, primary, survivor, &pri_ord, &proxy).await;

    let mut info = dialog.request(InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    let on_the_copy = survivor_of(&pri_ord, &w_b1, &w_b2).metrics();
    let counted =
        (on_the_copy.message_cap_terminated_total(), on_the_copy.event_cap_terminated_total());
    assert_eq!(counted, ended, "the copy ended it");

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    assert_eq!(windows_observed(&w_b1) + windows_observed(&w_b2), 1, "one window, one observation");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn a_takeover_copy_goes_on_from_its_primarys_messages() {
    let limits = Limits { messages: 5, events: 1_000 };
    a_copy_goes_on_from_its_primarys_count("window-messages-on-a-copy", limits, (1, 0)).await;
}

#[tokio::test(start_paused = true)]
async fn a_takeover_copy_goes_on_from_its_primarys_events() {
    let limits = Limits { messages: 6, events: 6 };
    a_copy_goes_on_from_its_primarys_count("window-events-on-a-copy", limits, (0, 1)).await;
}
