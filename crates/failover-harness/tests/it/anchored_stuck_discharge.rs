//! **A call whose opening turn a stuck poll holds inside its relay
//! allocation is discharged with its session released.** The relay never
//! answers the allocation, so the turn never lands what the relay allocated:
//! the record its creation wrote is all the node holds of the call. The host
//! reads the poll stuck and discharges the call from that record (ADR-0057
//! §6), and the record's anchor slot owes the session's release by its name.
//! A node whose endpoint left the slice meanwhile is no longer in charge of
//! the call: its discharge leaves the session to the backup that took the
//! call over and routed it under the same name.
//!
//! ```text
//!   0 s    alice ──INVITE──▶ proxy ──▶ primary: created, copy on the backup, 100
//!          primary ── allocate(name) ─▶ relay   (never answered)
//!   1 s    the primary's stuck poll read: the call discharged, the session released,
//!          the primary exits and departs
//!   2 s    alice CANCELs the INVITE: 481 from the backup, which holds nothing
//! ```

use std::time::Duration;

use b2bua::StuckDischarge;

use crate::anchored_support::{anchored_on, SharedRelay};
use crate::departure_support::placed;
use crate::inflight_resend::{bring_up, split_mut, survivor_of};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// How long after the INVITE the host reads the poll stuck: under the setup
/// budget (5 s), which would end the allocation's wait.
const READ_STUCK: Duration = Duration::from_secs(1);
/// The bound the host gives the discharge.
const DISCHARGE_WITHIN: Duration = Duration::from_secs(1);
/// When the caller gives up on the INVITE, after the discharge.
const GIVE_UP: Duration = Duration::from_secs(2);

#[tokio::test(start_paused = true)]
async fn a_birth_turn_stuck_inside_its_allocation_is_discharged_with_its_session_released() {
    let name = "anchored-birth-turn-stuck-inside-its-allocation";
    let (mut fh, relay) = anchored_on(name, SharedRelay::hanging_first());
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;

    let call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(READ_STUCK).await;
    let session = relay.asked();
    assert_eq!(relay.held(), session, "the primary's consult allocated, unanswered");
    let task = relay.hung_task().expect("the allocation's turn is stuck");

    let (primary, _) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let discharge = primary.discharge_stuck(&call_ref, task, DISCHARGE_WITHIN).await;
    assert_eq!(discharge, Some(StuckDischarge::BackupApplied), "the discharge ended");
    fh.advance(Duration::from_millis(100)).await;
    assert_eq!(relay.held(), Vec::<String>::new(), "the discharge released the session");
    assert_eq!(relay.released(), session, "by the name the allocation asked for");
    fh.mark(&pri_ord, None, "crash", "the stuck exit");
    primary.crash();
    fh.depart(&pri_ord);

    fh.advance(GIVE_UP - READ_STUCK).await;
    call.cancel().await.expect(481).await;
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let drained = fh
        .settle_terminal(async || {
            survivor.memory_clean() && !survivor.holds_any_trace(&call_ref).await
        })
        .await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert!(drained, "the backup holds nothing of the call");
    assert_eq!(relay.asked().len(), 1, "no node asks the relay again");
    assert_eq!(relay.held(), Vec::<String>::new());
    fh.assert_sip_rfc_clean(name);
    drop(proxy);
}

/// The primary's turn sticks inside its allocation; its endpoint then leaves
/// the slice and it is cut off the SIP plane, alive. The backup's departure
/// sweep asks the decision again, allocates under the call's name and
/// connects the call. The host then discharges the primary's stuck call:
/// the session stays held for the call the backup serves, and the backup's
/// end releases it.
#[tokio::test(start_paused = true)]
async fn a_discharge_on_a_node_out_of_the_slice_leaves_the_session_to_the_backup() {
    let name = "anchored-stuck-discharge-out-of-the-slice";
    let (mut fh, relay) = anchored_on(name, SharedRelay::hanging_first());
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(Duration::from_millis(50)).await;
    let task = relay.hung_task().expect("the allocation's turn is stuck");
    let primary_addr = split_mut(&pri_ord, &mut w_b1, &mut w_b2).0.sip_addr();
    fh.withdraw(&pri_ord);
    fh.cut_signalling(&pri_ord, primary_addr);

    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(OFFER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let session = relay.held();
    assert_eq!(relay.asked(), [session.clone(), session.clone()].concat(), "one name, twice");

    let (primary, _) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let discharge = primary.discharge_stuck(&call_ref, task, DISCHARGE_WITHIN).await;
    assert!(discharge.is_some(), "the discharge ended");
    fh.advance(Duration::from_millis(100)).await;
    assert_eq!(relay.held(), session, "the session stays held for the call the backup serves");
    assert_eq!(
        relay.released(),
        Vec::<String>::new(),
        "the node out of the slice releases nothing"
    );
    fh.mark(&pri_ord, None, "crash", "the stuck exit");
    primary.crash();
    fh.depart(&pri_ord);

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let drained = fh
        .settle_terminal(async || {
            survivor.memory_clean() && !survivor.holds_any_trace(&call_ref).await
        })
        .await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert!(drained, "the backup holds nothing of the call");
    assert_eq!(relay.held(), Vec::<String>::new(), "the backup's end released the session");
    drop(proxy);
}
