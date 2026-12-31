//! The end of a call whose run is stopped
//! ([`RunStop`](crate::realcall::RunStop)): each endpoint drops what it had
//! left to play and ends its own leg, while every endpoint goes on answering
//! the system under test. The caller CANCELs an INVITE once it drew a
//! provisional (RFC 3261 §9.1), ACKs a 2xx it kept its ACK of, and hangs up
//! an answered call (§15). A callee answers nothing new to its INVITE: the
//! CANCEL that reaches it draws its 200 and the INVITE's 487 (§9.2).

use std::time::Duration;

use tokio::time::Instant;

use super::barrier::await_pred;
use super::drive::{drive_goal, hang_up};
use super::goals::GoalStep;
use super::runner::ActorState;
use super::state::{LegPhase, ObservedState, StateInner};
use super::verdict::FailedAt;
use crate::StepError;

/// How long a stopped call gets to end on the wire.
const ENDS_WITHIN: Duration = Duration::from_secs(8);

/// How long the finals and ACKs still owed get once every leg ended: two T1.
const OWED_WITHIN: Duration = Duration::from_secs(1);

/// Resolves once the stopped call of `obs` is over on each of its legs, or at
/// [`ENDS_WITHIN`].
pub(super) async fn ended(obs: &ObservedState) {
    let until = Instant::now() + ENDS_WITHIN;
    if await_pred(obs, FailedAt::STOPPED, StateInner::every_party_ended, until).await.is_ok() {
        let until = until.min(Instant::now() + OWED_WITHIN);
        let _ = await_pred(obs, FailedAt::STOPPED, StateInner::ledger_closed, until).await;
    }
}

/// The run is stopped: `st` drops its goals, its retries and what it would
/// send beside its call, and gives the finals it held back.
pub(super) async fn begin(st: &mut ActorState<'_>) -> Result<(), StepError> {
    st.stopping = true;
    st.goals.abandon();
    st.late_loser = None;
    st.reinvite_retry = None;
    st.update_retry = None;
    super::side_acts::abandon(st);
    Box::pin(super::script::requeue_parked(st)).await?;
    super::answers::fire(st, None).await
}

/// End `st`'s own leg as far as it can be now: read again after each message,
/// it does each act once.
pub(super) async fn end(st: &mut ActorState<'_>) -> Result<(), StepError> {
    if st.dialogs.unacked.is_some() {
        super::response::ack_withheld_final(st).await?;
    }
    let (cancelled, confirmed, hung_up) = st.obs.with_snapshot(|s| {
        let leg = s.leg_ref(st.role);
        let confirmed = leg.is_some_and(|leg| leg.phase() == LegPhase::Confirmed);
        (leg.is_some_and(|leg| leg.cancel_sent()), confirmed, s.leg_hung_up(st.role))
    });
    if st.dialogs.pending_invite.is_some() {
        if st.scope.is_early() && !cancelled {
            Box::pin(drive_goal(st, GoalStep::Cancel { stated: Vec::new() })).await?;
        }
    } else if st.originates && confirmed && !hung_up {
        hang_up(st, &[], "stop").await?;
    }
    Ok(())
}
