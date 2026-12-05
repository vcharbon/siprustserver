//! **An anchored undecided call of a node replaced at once holds one relay
//! session, whichever node allocates it.** The endpoint leaves the
//! membership while the process lives two more seconds, its replication
//! streams cut, and a replacement of the same ordinal comes up beside it
//! (ADR-0031 case 2). The survivor's stream confirms the departure, whose
//! sweep asks the decision again and allocates the session; the
//! replacement reclaims the call, writes it, asks again and allocates under
//! the same name, so the relay answers it the session it holds; the copy,
//! written over, stands down (ADR-0047 D7) and releases nothing. The
//! replacement dials the callee, and the call's end releases the session.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ elder ── creation write ─▶ survivor   (decision slow)
//!   elder withdrawn · survivor asks again, allocate(name)
//!   replacement reclaims, asks again, allocate(name) · the copy stands down
//!   elder killed · bob dialled once, answers, hangs up: the session is released
//! ```

use std::sync::atomic::Ordering;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use failover_harness::{assert_call_fully_released, total_cdrs_for, WorkerHealth};

use crate::anchored_support::anchored;
use crate::departure_support::{bring_up_deciding, placed, CountedDecision};
use crate::inflight_resend::{split_mut, survivor_of};
use crate::undecided_call_settled_on_departure::{dialled, rejections_to};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// How long the routing decision takes to answer: longer than every step
/// before the elder's kill.
const DECISION_DELAY: Duration = Duration::from_secs(3);

#[tokio::test(start_paused = true)]
async fn an_anchored_call_of_a_node_replaced_at_once_holds_one_session_to_its_end() {
    let name = "anchored-undecided-call-abrupt-replacement";
    let (mut fh, relay) = anchored(name);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = std::sync::Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, DECISION_DELAY);
    let (proxy, mut w_b1, mut w_b2) = bring_up_deciding(&mut fh, decision).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;

    let bak_ord = if pri_ord == "b1" { "b2" } else { "b1" };
    fh.withdraw(&pri_ord);
    fh.cut_streams(&pri_ord, bak_ord);
    fh.advance(Duration::from_millis(400)).await;
    let replacement = fh.spawn_replacement(&pri_ord).await;
    fh.readmit(&pri_ord, replacement.sip_addr());
    fh.advance(Duration::from_millis(1_600)).await;
    let (elder, _survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    fh.mark(&pri_ord, None, "crash", "the removed process is killed at its grace");
    elder.crash();
    for _ in 0..120 {
        fh.advance(Duration::from_millis(500)).await;
        if replacement.is_ready() {
            break;
        }
    }
    assert!(replacement.is_ready(), "the replacement re-hydrated and became ready");
    proxy.set_health(&pri_ord, WorkerHealth::Alive);

    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(OFFER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive_absorbing("ACK", &["INVITE"]).await;
    let asked = relay.asked();
    assert!(asked.len() >= 2, "the survivor and the replacement allocated: {asked:?}");
    assert!(asked.iter().all(|n| *n == asked[0]), "under one name: {asked:?}");
    assert_eq!(relay.held(), vec![asked[0].clone()], "the live call holds its one session");
    assert_eq!(relay.released(), Vec::<String>::new(), "the copy's stand-down released nothing");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(10)).await;
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller is not refused");
    assert_eq!(dialled(&fh, &bob), 1, "the callee is dialled once");
    assert_eq!(consults.load(Ordering::SeqCst), 3, "asked by the copy and the replacement");
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let nodes = [&replacement, survivor];
    let drained = fh
        .settle_terminal(async || {
            nodes[0].memory_clean()
                && nodes[1].memory_clean()
                && !nodes[0].holds_any_trace(&call_ref).await
                && !nodes[1].holds_any_trace(&call_ref).await
        })
        .await;
    assert!(drained, "the cluster drains the call within the settle budget");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.held(), Vec::<String>::new(), "the call's end released the session");
    assert_eq!(total_cdrs_for(&nodes, &call_ref), 1, "exactly one CDR across the cluster");
    assert_call_fully_released(&nodes, &call_ref).await;
    drop((replacement, proxy));
}
