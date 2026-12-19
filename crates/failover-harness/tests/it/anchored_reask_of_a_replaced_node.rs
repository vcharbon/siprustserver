//! **An anchored undecided call of a node replaced at once holds one relay
//! session, whichever node allocates it.** The endpoint leaves the
//! membership while the process lives two more seconds, and a replacement of
//! the same ordinal comes up beside it (ADR-0031 case 2). The replacement
//! reclaims the call, writes it, asks the decision again and allocates the
//! session; it dials the callee, and the call's end releases the session.
//!
//! - **Streams cut** with the withdrawal: the survivor's stream confirms the
//!   departure, whose sweep asks again and allocates first; the replacement
//!   allocates under the same name, so the relay answers it the session it
//!   holds, and the copy, written over, stands down (ADR-0047 D7) and
//!   releases nothing.
//! - **Streams up** for the two seconds: the survivor's departure waits for
//!   the stream's end and is called off once the replacement is admitted, so
//!   it never sweeps; the replacement is the one node that asks again and
//!   allocates.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ elder ── creation write ─▶ survivor   (decision slow)
//!   elder withdrawn [streams cut: survivor asks again, allocate(name)]
//!   replacement reclaims, asks again, allocate(name) · a copy stands down
//!   elder killed · bob dialled once, answers, hangs up: the session is released
//! ```

use std::collections::HashSet;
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

/// What becomes of the removed process's replication streams at its
/// withdrawal.
#[derive(Clone, Copy)]
enum Streams {
    /// Cut with the withdrawal, so the survivor's stream confirms the
    /// departure at once.
    Cut,
    /// Kept up until the process is killed.
    Up,
}

/// What the relay and the decision saw of one replaced node's call.
struct Allocations {
    /// The session names allocated, in order, by the time of the answer.
    asked: Vec<String>,
    /// The session names released by the time the call is over.
    released: Vec<String>,
    /// How many times the routing decision was asked, by the time the call
    /// is hung up.
    consults: usize,
}

/// One anchored undecided call whose node is withdrawn and replaced at
/// once, run to its end: at the answer the relay holds the one session every
/// allocation named and released none; at the end the caller was never
/// refused, the callee dialled once and by the replacement alone, the call
/// drained from both live nodes with one CDR, and the relay holds nothing.
async fn replaced_at_once(name: &str, streams: Streams) -> Allocations {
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
    if let Streams::Cut = streams {
        fh.cut_streams(&pri_ord, bak_ord);
    }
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
    assert!(!asked.is_empty(), "a node allocated the call's session");
    assert!(asked.iter().all(|n| *n == asked[0]), "under one name: {asked:?}");
    assert_eq!(relay.held(), vec![asked[0].clone()], "the live call holds its one session");
    assert_eq!(relay.released(), Vec::<String>::new(), "the copy's stand-down released nothing");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(10)).await;
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller is not refused");
    assert_eq!(dialled(&fh, &bob), 1, "the callee is dialled once");
    let diallers: HashSet<_> = fh
        .sip_entries()
        .iter()
        .filter(|e| e.to == proxy.addr() && e.from != alice.addr() && e.opens_with("INVITE "))
        .map(|e| e.from)
        .collect();
    let replacement_alone = HashSet::from([replacement.sip_addr()]);
    assert_eq!(diallers, replacement_alone, "the replacement alone dials the callee");
    let consults = consults.load(Ordering::SeqCst);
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
    let released = relay.released();
    fh.tear_down().await;
    drop((replacement, proxy));
    Allocations { asked, released, consults }
}

#[tokio::test(start_paused = true)]
async fn an_anchored_call_of_a_node_replaced_at_once_holds_one_session_to_its_end() {
    let run = replaced_at_once("anchored-undecided-call-abrupt-replacement", Streams::Cut).await;
    assert!(run.asked.len() >= 2, "the survivor and the replacement allocated: {:?}", run.asked);
    assert_eq!(run.consults, 3, "asked by the elder, the copy and the replacement");
}

#[tokio::test(start_paused = true)]
async fn a_replaced_node_whose_streams_stay_up_leaves_the_replacement_one_allocation() {
    let run = replaced_at_once("anchored-undecided-call-replacement-streams-up", Streams::Up).await;
    assert_eq!(run.asked.len(), 1, "the replacement alone allocated: {:?}", run.asked);
    assert_eq!(run.consults, 2, "asked by the elder and the replacement, never by the survivor");
    assert_eq!(run.released, run.asked, "the call's end released its one session");
}
