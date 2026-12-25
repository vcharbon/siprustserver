//! **A refused re-INVITE whose ACK the primary read is over for its backup
//! too.** A party's re-INVITE is refused and it ACKs the refusal, which ends
//! the transaction (RFC 3261 §17.2.1). The primary dies a second later. The
//! record says no refusal awaits its ACK, so nothing of the call is in flight:
//! the backup's sweep leaves it alone. The caller's INFO, sent past the
//! refusal's first repeats, brings the call to the node that serves it next,
//! which sends the refusal no more, and the call goes on to her BYE.
//!
//! ```text
//!   alice ─re-INVITE─▶ b1 ─re-INVITE─▶ bob ─488─▶ b1 ─488─▶ alice ─ACK─▶ b1
//!                      ✗ b1 killed 1 s after that ACK ✗
//!   alice ─INFO─▶ b2, or b1 restarted at its address ─INFO─▶ bob, 200
//!   no 488 leaves with it nor after it; one 488 in all
//! ```
//!
//! Timing axes: the kill 1 s after the ACK, its turn long replicated; the
//! primary gone for good, or restarted at its address and serving the call
//! from the record it reclaims.
//!
//! Beyond the failover sweep: no sweep call has a refused re-INVITE.

use std::time::Duration;

use failover_harness::sweep::{ALICE, BOB};
use failover_harness::Incident;
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::request_settled_by_the_copy::{routed_to_bob, Fault, Scene};

/// Past several rungs of Timer G (RFC 3261 §17.2.1), which T2 caps at 4 s.
const PAST_TIMER_G_RUNGS: Duration = Duration::from_secs(12);

/// Which party sends the re-INVITE.
#[derive(Clone, Copy)]
enum Originator {
    Caller,
    Callee,
}

/// What becomes of the primary.
#[derive(Clone, Copy, PartialEq)]
enum Primary {
    Gone,
    Restarted,
}

/// The 488s that left for `to`, whether or not they arrived.
fn refusals_sent(s: &Scene, to: &str) -> usize {
    let to = to.parse::<std::net::SocketAddr>().expect("an address");
    let entries = s.cluster.fh.sip_entries();
    entries.iter().filter(|e| e.to == to && e.opens_with("SIP/2.0 488 ")).count()
}

async fn acked_before_the_kill(name: &str, by: Originator, primary: Primary) {
    let (mut s, mut caller, mut callee) = Scene::answered_from(name, &routed_to_bob()).await;
    let (dialog, from, to, sdp) = match by {
        Originator::Caller => (&mut caller, ALICE, s.bob.clone(), OFFER),
        Originator::Callee => (&mut callee, BOB, s.alice.clone(), ANSWER),
    };
    let mut round = dialog.reinvite(Some(sdp)).await;
    to.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    round.expect(488).await;
    to.receive("ACK").await;
    s.cluster.fh.advance(Duration::from_secs(1)).await;

    s.cluster.fh.strike(Incident::PrimaryKilled);
    s.cluster.kill(&s.placement.primary, &s.placement.backup);
    s.cluster.fh.advance(Duration::from_millis(200)).await;
    let taken = s.cluster.node(&s.placement.backup).serves(&s.call_ref);
    if primary == Primary::Restarted {
        s.primary_back(Fault::RestartInPlace).await;
    }
    s.stays_up(PAST_TIMER_G_RUNGS).await;
    let mut info = caller.request(InDialogMethod::Info, None).await;
    s.bob.receive_tolerating("INFO", &["OPTIONS"]).await.respond(200, "OK").await;
    info.expect_tolerating(200, &["OPTIONS"]).await;
    s.stays_up(PAST_TIMER_G_RUNGS).await;
    assert_eq!(refusals_sent(&s, from), 1, "the ACKed refusal is sent once in all");
    assert!(!taken, "the sweep leaves a call with nothing in flight");

    s.cluster.fh.assert_sip_rfc_clean(name);
    s.ends(caller).await;
}

macro_rules! cell {
    ($name:ident, $by:ident, $primary:ident) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            let (by, primary) = (Originator::$by, Primary::$primary);
            acked_before_the_kill(stringify!($name), by, primary).await;
        }
    };
}

cell!(a_callers_refused_reinvite_then_the_backup, Caller, Gone);
cell!(a_callees_refused_reinvite_then_the_backup, Callee, Gone);
cell!(a_callers_refused_reinvite_then_a_restart_in_place, Caller, Restarted);
