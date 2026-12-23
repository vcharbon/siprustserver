//! **A re-INVITE the takeover copy settled is not asked again by a primary
//! that thaws with its copies unread.** The primary freezes whole, as a
//! process its host stops: it reads nothing off its socket, its router takes
//! no turn, its running time stops and its replication streams stall both
//! ways. A party sends a re-INVITE into the freeze, so the first copies wait
//! in the primary's socket; the next one, sent once the proxy reads the
//! primary dead, reaches the backup, which takes the call over and settles
//! the re-INVITE: accepted, refused, or CANCELled by its originator. At the
//! thaw the primary reads the waiting copies. They name a transaction the
//! call's record holds settled (RFC 3261 §17.2.1): the other party is asked
//! once, the originator's INVITE draws one final status, and the call goes on
//! to the caller's BYE with one CDR.
//!
//! ```text
//!   alice ─INVITE─▶ b1 ─INVITE─▶ bob, 200, ACK; replicated to b2
//!   F         b1 frozen: socket, router, running time, both stream directions
//!   F+0.2 s   alice ─re-INVITE─▶ proxy ─▶ b1's socket, again at F+0.7 s, F+1.7 s
//!   F+3 s     the proxy reads b1 dead
//!   F+3.7 s   alice's next copy ─▶ proxy ─▶ b2: taken over, relayed ─▶ bob
//!             200 and ACK, 488, or 180, CANCEL and 487
//!   F+8 s     b1 thaws with the streams back and reads the three copies
//!   bob is asked nothing more; past Timers B and H no BYE; alice hangs up
//! ```
//!
//! Timing axes, from the freeze F: the re-INVITE at F+0.2 s, so nothing of it
//! is read before the freeze; the freeze lasts 8 s; the backup's round is
//! over before the thaw; the heal, the read of the socket and the proxy's
//! `alive` come with the thaw. The waiting copies and the backup's write
//! reach the primary's router in either order: the copies wait behind the
//! catch-up either way (ADR-0045 item 12).
//!
//! Beyond the failover sweep: no sweep fault freezes a worker alone.

use std::collections::HashMap;
use std::time::Duration;

use b2bua_harness::{InboundPace, Pace};
use failover_harness::cluster::ClusterRecipe;
use failover_harness::sweep::BOB;
use failover_harness::WorkerHealth;
use scenario_harness::Agent;
use sip_message::Method;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::inflight_resend::last_request_sent;
use crate::request_settled_by_the_copy::{answer, Final, Round, Scene};
use crate::thaw_after_a_takeover::{advance_to, requests_to, T1};

/// When the re-INVITE leaves its originator, after the freeze.
const ASKED_AT: Duration = Duration::from_millis(200);
/// When the proxy reads the frozen primary dead, after the freeze: between
/// the originator's third copy and its fourth.
const READ_DEAD_AT: Duration = Duration::from_millis(3_000);
/// When the primary thaws, after the freeze.
const THAWS_AT: Duration = Duration::from_millis(8_000);
/// From the thaw past the catch-up bound (`B2BUA_THAW_CATCHUP_MS`, 2 s): the
/// copies held behind it are served.
const COPIES_SERVED_WITHIN: Duration = Duration::from_millis(3_000);

/// Which party sends the re-INVITE.
#[derive(Clone, Copy)]
enum Originator {
    Caller,
    Callee,
}

/// The primary stops whole: its socket is read by nobody.
pub(crate) fn freeze(s: &mut Scene, socket: &InboundPace) {
    let (primary, backup) = (s.placement.primary.clone(), s.placement.backup.clone());
    s.cluster.fh.mark(&primary, None, "freeze", "the primary stops; its streams stall both ways");
    socket.hold();
    s.cluster.fh.turn_points().router_pace().set(&primary, Pace::Frozen);
    s.cluster.node(&primary).awake().expect("the primary replicates").hold();
    s.cluster.fh.stall(&primary, &backup);
    s.cluster.fh.stall(&backup, &primary);
}

/// The primary runs again, its streams back, and the proxy reads it alive.
pub(crate) fn thaw(s: &mut Scene, socket: &InboundPace) {
    let (primary, backup) = (s.placement.primary.clone(), s.placement.backup.clone());
    s.cluster.fh.mark(&primary, None, "thaw", "the primary runs again with the copies unread");
    s.cluster.fh.heal(&primary, &backup);
    socket.release();
    s.cluster.node(&primary).awake().expect("the primary replicates").release();
    s.cluster.fh.turn_points().router_pace().set(&primary, Pace::Free);
    s.cluster.proxy.set_health(&primary, WorkerHealth::Alive);
}

/// `from`'s re-INVITE, unanswered, goes again (RFC 3261 §17.1.1.2).
async fn reinvite_again(s: &Scene, from: &Agent) {
    let (copy, to) = last_request_sent(&s.cluster.fh, from.addr(), &Method::Invite);
    from.try_send_datagram(&copy, to).await.expect("the re-INVITE goes again");
}

async fn settled_while_the_primary_is_frozen(name: &str, by: Originator, end: Final) {
    let socket = InboundPace::new();
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.inbound_paces = HashMap::from([("b1".to_string(), socket.clone())]);
    let (mut s, mut caller, mut callee) = Scene::answered_from(name, &recipe).await;
    let (dialog, from, to, sdp) = match by {
        Originator::Caller => (&mut caller, s.alice.clone(), s.bob.clone(), OFFER),
        Originator::Callee => (&mut callee, s.bob.clone(), s.alice.clone(), ANSWER),
    };
    let invited = requests_to(&s.cluster.fh, to.addr(), "INVITE");

    let frozen = s.cluster.fh.now_ms();
    freeze(&mut s, &socket);
    advance_to(&s.cluster.fh, frozen, ASKED_AT).await;
    let mut round = Round::Reinvite(dialog.reinvite(Some(sdp)).await);
    for copy in [1, 3] {
        advance_to(&s.cluster.fh, frozen, ASKED_AT + copy * T1).await;
        reinvite_again(&s, &from).await;
    }
    advance_to(&s.cluster.fh, frozen, READ_DEAD_AT).await;
    s.cluster.proxy.set_health(&s.placement.primary, WorkerHealth::Dead);
    advance_to(&s.cluster.fh, frozen, ASKED_AT + 7 * T1).await;
    reinvite_again(&s, &from).await;
    let mut asked = to.receive_tolerating("INVITE", &["OPTIONS"]).await;
    assert!(s.cluster.node(&s.placement.backup).serves(&s.call_ref), "the backup took it over");
    answer((&s, dialog), &mut round, &mut asked, end).await;

    advance_to(&s.cluster.fh, frozen, THAWS_AT).await;
    thaw(&mut s, &socket);
    s.stays_up(COPIES_SERVED_WITHIN).await;
    let asked = requests_to(&s.cluster.fh, to.addr(), "INVITE") - invited;
    assert_eq!(asked, 1, "the copies read at the thaw are not relayed to {}", to.addr());
    s.goes_on().await;
    s.ends(caller).await;
}

macro_rules! cell {
    ($name:ident, $by:ident, $end:ident) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            let (by, end) = (Originator::$by, Final::$end);
            settled_while_the_primary_is_frozen(stringify!($name), by, end).await;
        }
    };
}

cell!(a_reinvite_accepted_during_the_freeze, Caller, Accepted);
cell!(a_reinvite_refused_during_the_freeze, Caller, Refused);
cell!(a_reinvite_cancelled_during_the_freeze, Caller, Cancelled);
cell!(a_callees_reinvite_refused_during_the_freeze, Callee, Refused);
