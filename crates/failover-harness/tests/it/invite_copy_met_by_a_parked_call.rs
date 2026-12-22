//! **A caller who heard nothing of her INVITE is served by its restarted
//! primary.** The turn that routes her call is applied at the backup and the
//! primary dies before a message of that turn left, her 100 and the callee's
//! INVITE among them. It restarts in place ahead of any dead verdict and
//! parks the call until its own endpoint reads ready. Her INVITE's
//! retransmission (RFC 3261 §17.1.1.2) meets the parked call: it names the
//! INVITE's own transaction (§17.2.3), so it is no merged request, and nothing
//! answers it. The armed call then serves her: the callee is dialled once, and
//! his 200 is hers.
//!
//! Armed past the start bound counted from her INVITE's receipt (ADR-0070),
//! the call dials no one: a caller still repeating heard no 100, and may have
//! been failed over already. She is refused the bare 503.
//!
//! ```text
//!   alice ──INVITE──▶ P writes the call · S applies it · P dies, restarts
//!   P holds the call parked, its endpoint reading not ready
//!   alice ──INVITE copy──▶ P: nothing answers it
//!   P's endpoint reads ready ──INVITE──▶ bob ──200──▶ P ──200──▶ alice
//! ```
//!
//! The timing axes: each replication frame takes 20 ms each way; the kill
//! lands at the instant the backup applied the write, its report not yet sent;
//! the backup takes nothing over, no verdict on the primary being taken; the
//! primary's endpoint reads not ready when the copy arrives, and ready a
//! second later, inside the start bound, or six seconds later, past it.
//!
//! Beyond the failover sweep: a primary restarted ahead of any dead verdict,
//! its calls parked while its endpoint reads not ready.

use std::collections::BTreeSet;
use std::time::Duration;

use failover_harness::{TurnAt, TurnPoint};
use scenario_harness::ClientInvite;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

use crate::away_backup_support::{caller_hangs_up, ANSWER};
use crate::restart_ahead_support::{Scene, BACKUP, PRIMARY};

/// The delay of each replication stream between the two workers, each way.
const ONE_WAY_MS: u64 = 20;
/// The restarted primary's whole bootstrap over that link, with room.
const RESTORED_WITHIN: Duration = Duration::from_secs(5);
/// How long the primary's endpoint reads not ready once the copy arrived.
const PARKED_FOR: Duration = Duration::from_secs(1);
/// Past the start bound, 4 s from the INVITE's receipt.
const PARKED_PAST_THE_START_BOUND: Duration = Duration::from_secs(6);

/// The branches of the INVITEs sent to the callee.
fn dialled(s: &Scene) -> BTreeSet<String> {
    let parser = CustomParser::new();
    let to_bob = s.fh.sip_entries().into_iter().filter(|e| e.to == s.bob.addr());
    to_bob
        .filter_map(|e| match parser.parse(&e.raw) {
            Ok(SipMessage::Request(r)) if r.method() == Method::Invite => {
                r.top_via().branch().map(str::to_string)
            }
            _ => None,
        })
        .collect()
}

/// The caller's INVITE is routed, nothing of that turn left, and the restarted
/// primary holds the call parked.
async fn routed_and_parked(name: &str) -> (Scene, ClientInvite, String) {
    let mut s = Scene::start(name).await;
    s.fh.delay(PRIMARY, BACKUP, ONE_WAY_MS);
    s.fh.delay(BACKUP, PRIMARY, ONE_WAY_MS);
    let applied = s.fh.turn_points().arm(TurnAt { turn: 1, point: TurnPoint::Applied });
    let call = s.invite().await;
    let held = applied.await.expect("the backup applies the INVITE's turn");
    assert_eq!(held.node, BACKUP, "held where the backup applied the write");
    let call_ref = held.call_ref.clone();
    assert_eq!(s.replica(&call_ref).await.b_legs.len(), 1, "the record holds the callee's leg");
    assert!(s.reached(s.alice.addr(), 0).is_empty(), "the caller heard nothing");
    assert!(s.reached(s.bob.addr(), 0).is_empty(), "the callee was not dialled");
    s.fh.flap_not_ready(PRIMARY);
    s.restart_the_primary().await;
    held.release();
    s.primary_ready_within(RESTORED_WITHIN).await;
    assert!(s.primary.parks(&call_ref), "the restarted primary holds the call parked");
    (s, call, call_ref)
}

/// [`routed_and_parked`], and her copy draws nothing for `parked`, past which
/// the primary's endpoint reads ready.
async fn routed_parked_and_repeated(name: &str, parked: Duration) -> (Scene, ClientInvite, String) {
    let (mut s, call, call_ref) = routed_and_parked(name).await;
    let since = s.recorded();
    call.retransmit().await;
    s.fh.advance(parked).await;
    let answered = s.reached(s.alice.addr(), since);
    assert!(answered.is_empty(), "nothing answers the copy while parked: {answered:?}");
    s.fh.flap_ready(PRIMARY);
    (s, call, call_ref)
}

#[tokio::test(start_paused = true)]
async fn a_callers_copy_met_by_her_routed_parked_call_is_served_once_armed() {
    let name = "copy-on-a-routed-parked-call";
    let (s, call, call_ref) = routed_parked_and_repeated(name, PARKED_FOR).await;
    served_whole(name, s, call, &call_ref).await;
}

/// The callee is dialled once and answers; the caller hangs up.
async fn served_whole(name: &str, s: Scene, mut call: ClientInvite, call_ref: &str) {
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.fh.advance(Duration::from_millis(500)).await;
    let branches = dialled(&s);
    assert_eq!(branches.len(), 1, "the callee is dialled once: {branches:?}");
    caller_hangs_up(&mut dialog, &s.bob).await;
    s.ends(name, call_ref).await;
}

#[tokio::test(start_paused = true)]
async fn a_routed_call_armed_past_the_start_bound_of_a_caller_still_repeating_dials_no_one() {
    let name = "copy-on-a-routed-parked-call-past-the-start-bound";
    let past = PARKED_PAST_THE_START_BOUND;
    let (s, mut call, call_ref) = routed_parked_and_repeated(name, past).await;

    s.fh.advance(Duration::from_millis(500)).await;
    let to_bob = s.reached(s.bob.addr(), 0);
    assert!(to_bob.is_empty(), "nothing ever reaches the callee: {to_bob:?}");
    call.expect(503).await;
    s.ends(name, &call_ref).await;
}

/// Every copy she repeats is lost on the way: nothing tells the primary that
/// she heard no 100, and a routed call is served. A guard.
#[tokio::test(start_paused = true)]
async fn a_routed_call_armed_past_the_start_bound_with_no_copy_met_is_served() {
    let name = "routed-parked-call-past-the-start-bound";
    let (mut s, call, call_ref) = routed_and_parked(name).await;
    s.fh.advance(PARKED_PAST_THE_START_BOUND).await;
    s.fh.flap_ready(PRIMARY);
    served_whole(name, s, call, &call_ref).await;
}
