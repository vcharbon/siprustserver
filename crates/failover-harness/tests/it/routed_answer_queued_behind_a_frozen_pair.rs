//! **A routed answer queued on a backup frozen with its primary.** Both
//! workers stop taking turns at once, as when their host freezes, and the
//! primary's replication stream to the backup stalls with them. The callee
//! answers the ringing call; its 200 queues at the frozen primary. The proxy
//! reads the primary dead while the backup, frozen, reads nothing, so the
//! callee's next 2xx retransmission (RFC 3261 §13.3.1.4) is routed to the
//! backup (ADR-0055 §8) and queues there. The primary thaws first; its
//! thaw fence holds the 200 until its backup's stream answers a request sent
//! after the thaw (ADR-0045 item 12), which the stall delays until it heals.
//! The stream resumes, carrying the primary's frames to the backup and the
//! backup's answer to the primary, which relays the 200; the caller's ACK
//! reaches the callee through it. The backup thaws
//! last and takes its queued 2xx: the primary spoke on the backup's own stream
//! after that 2xx arrived, so nothing is taken over, no copies meet diverged,
//! and the call lives on to the caller's BYE with one CDR.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ b1 ─INVITE─▶ bob, 180 back; replicated to b2
//!   F         b1, b2 frozen; b1 → b2 replication stalled
//!   F+0.1 s   bob ─200─▶ proxy ─▶ b1 (queued)
//!   F+3 s     the proxy reads b1 dead, b2 alive
//!   F+3.6 s   bob's 2xx retransmission ─▶ proxy ─▶ b2 (queued)
//!   F+5 s     the proxy reads b1 alive; b1 thaws: the 200 is held
//!   F+5.5 s   the stream resumes: b2 applies b1's writes, b1 catches up:
//!             200 ─▶ alice, ACK ─▶ bob
//!   F+6 s     b2 thaws: its queued 2xx takes nothing over
//!   alice ─BYE─▶ b1 ─▶ bob; one CDR
//! ```
//!
//! Timing axes, from the freeze F: the freeze lasts 5 s on the primary and
//! 6 s on the backup, under the loop-stall readiness threshold (10 s); the
//! stall runs from F to F+5.5 s, past the pullers' idle bound (2 s), so the
//! backup's stream from the primary is left and reopened meanwhile; the
//! proxy's dead verdict lasts from F+3 s to F+5 s. The backup applies the
//! primary's writes before it thaws, whatever the in-order draining of its
//! event queue.
//!
//! Beyond the failover sweep: no sweep fault freezes a worker.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{FailoverHarness, WorkerHealth};
use repl_net::frame::Partition;

use crate::departure_support::{bring_up_deciding, call_id_placed_on};
use crate::inflight_resend::{settle_to_one_cdr, REPLICATE};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The call's primary, the worker its Call-ID is placed on, and its backup.
const PRIMARY: &str = "b1";
const BACKUP: &str = "b2";
/// When the callee answers, after the freeze.
const ANSWERED_AT: Duration = Duration::from_millis(100);
/// RFC 3261 T1: the callee's 2xx goes again T1 after it first left, each
/// later copy twice the previous gap (§13.3.1.4).
const T1: Duration = Duration::from_millis(500);
/// When the proxy reads the primary dead, after the freeze: after the 2xx's
/// second copy, before its third.
const READ_DEAD_AT: Duration = Duration::from_millis(3_000);
/// When the primary thaws and the proxy reads it alive, after the freeze.
const PRIMARY_THAWS_AT: Duration = Duration::from_millis(5_000);
/// When the primary's stream to the backup resumes, after the freeze.
const RESUMES_AT: Duration = Duration::from_millis(5_500);
/// When the backup thaws, after the freeze.
const BACKUP_THAWS_AT: Duration = Duration::from_millis(6_000);
/// The 2xx copy the proxy routes to the backup: the third, 7·T1 after the
/// 2xx first left.
const ROUTED_COPY_AT: Duration = Duration::from_millis(100 + 7 * 500);
const _: () = assert!(READ_DEAD_AT.as_millis() < ROUTED_COPY_AT.as_millis());
const _: () = assert!(ROUTED_COPY_AT.as_millis() < PRIMARY_THAWS_AT.as_millis());

/// The 200 responses to an INVITE delivered to `to`.
fn answers_to(fh: &FailoverHarness, to: SocketAddr) -> usize {
    fh.sip_entries()
        .iter()
        .filter(|e| e.to == to && e.delivered && e.opens_with("SIP/2.0 200 "))
        .filter(|e| e.cseq_method().as_deref() == Some("INVITE"))
        .count()
}

/// Advance the paused clock to `at` after `origin`, epoch ms on `fh`'s clock.
async fn advance_to(fh: &FailoverHarness, origin: i64, at: Duration) {
    let left = origin + at.as_millis() as i64 - fh.now_ms();
    assert!(left > 0, "{at:?} after the freeze is still ahead: {left} ms");
    fh.advance(Duration::from_millis(left.unsigned_abs())).await;
}

#[tokio::test(start_paused = true)]
async fn a_routed_answer_queued_on_a_backup_frozen_with_its_primary_takes_nothing_over() {
    let name = "routed-answer-queued-behind-a-frozen-pair";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, route).await;
    let pace = fh.turn_points().router_pace().clone();

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_call_id(call_id_placed_on(PRIMARY, "routed-answer-frozen-pair"))
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    fh.advance(REPLICATE).await;
    let call_ref = w_b2.scan_one_backed_up(PRIMARY).await.expect("the call reached its backup");
    let hydrated = w_b2.metrics().repl_takeover_hydrated_total();

    let frozen = fh.now_ms();
    fh.mark(PRIMARY, Some(BACKUP), "freeze", "both routers stop; the stream stalls");
    pace.set(PRIMARY, Pace::Frozen);
    pace.set(BACKUP, Pace::Frozen);
    fh.stall(PRIMARY, BACKUP);

    advance_to(&fh, frozen, ANSWERED_AT).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    for copy in [1, 3] {
        advance_to(&fh, frozen, ANSWERED_AT + copy * T1).await;
        assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    }
    advance_to(&fh, frozen, READ_DEAD_AT).await;
    fh.mark("proxy", None, "misread", "the proxy reads the frozen primary dead");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    advance_to(&fh, frozen, ROUTED_COPY_AT).await;
    assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");

    advance_to(&fh, frozen, PRIMARY_THAWS_AT).await;
    fh.mark(PRIMARY, None, "thaw", "the primary takes turns again; its backup cannot catch up");
    proxy.set_health(PRIMARY, WorkerHealth::Alive);
    pace.set(PRIMARY, Pace::Free);

    advance_to(&fh, frozen, RESUMES_AT).await;
    assert_eq!(answers_to(&fh, ALICE.parse().unwrap()), 0, "the thaw holds the 200");
    fh.heal(PRIMARY, BACKUP);
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    advance_to(&fh, frozen, BACKUP_THAWS_AT).await;
    assert!(
        w_b1.flow_caught_up(BACKUP, Partition::Bak),
        "the backup applied the primary's writes before it thaws"
    );
    assert_eq!(answers_to(&fh, w_b2.sip_addr()), 1, "one 2xx copy was routed to the backup");
    fh.mark(BACKUP, None, "thaw", "the backup takes its queued events");
    pace.set(BACKUP, Pace::Free);
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(
        w_b2.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the queued 2xx takes nothing over: the primary spoke on the stream after it arrived"
    );
    assert!(!w_b2.serves(&call_ref), "the backup serves nothing");
    assert!(w_b1.serves(&call_ref), "the primary keeps the call");
    for node in [&w_b1, &w_b2] {
        assert_eq!(node.metrics().repl_copies_diverged_total(), 0, "no copies diverged");
    }

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    assert_eq!(
        w_b2.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "nothing was taken over once the backup's confirmation had its bounds"
    );
    for node in [&w_b1, &w_b2] {
        assert_eq!(node.metrics().repl_copies_diverged_total(), 0, "no copies ever diverged");
    }
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
