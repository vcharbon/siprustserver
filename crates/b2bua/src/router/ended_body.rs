//! What an ended body met with no live copy of its call here is owed
//! (ADR-0020 X3, ADR-0055 §3, §5): the final it may still owe its caller
//! ([`super::owed_final`]), what this node composed for it and may not have
//! sent, with the callees' finals that come to it (`super::materialise::unsent_seeds`),
//! the limiter release sent
//! with no turn ([`super::owed_limiter_key`]) and, behind the same gates, its
//! relay session's (`crate::anchor::release_owed`), and its discharge off the
//! wire ([`super::off_wire`]), forced when the body was caught mid-teardown. No
//! other request the body awaits an answer to is sent again: it is made for its
//! answer, and an ended or ending call needs none.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use call::{Call, CallModelState};

use super::materialise::unsent_seeds;
use super::off_wire;
use super::placed_seeds;
use super::RouterCtx;
use crate::store::{Enveloped, MaterialiseOrigin, TurnGuard};

/// Why this node met an ended body it holds no live copy of.
#[derive(Clone, Copy, Debug)]
pub(super) enum Cause {
    /// The call's primary departed: the departure sweep.
    Departed,
    /// The call's primary is read dead; `still` when the verdict still holds
    /// as the body is met.
    ReadDead { still: bool },
    /// This node's own call, reclaimed from its partition.
    Reclaim,
    /// An acting backup's reverse flush of this node's call.
    ReverseFlush,
    /// A call no node ended whose replica outlived its TTL, its primary gone:
    /// departed, or read dead here and not ready.
    Ghost,
    /// A deferred terminal whose replica outlived its TTL, its primary gone:
    /// departed, or read dead here and not ready.
    Unclaimed,
    /// A deferred terminal whose replica outlived its TTL, its primary a member
    /// that may still reconcile it, evicted at the reap.
    Evicted,
}

/// How the body is discharged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Discharge {
    /// As it is: it carries its own CDR.
    AsIs,
    /// Every leg forced terminal and a CDR appended.
    Forced,
}

/// What the body is owed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Disposition {
    pub(super) owed_final: bool,
    /// The finals and the requests this node composed for the call and may not
    /// have sent, and the INVITEs the other owner cancelled, their finals due here.
    pub(super) unsent: bool,
    /// The release, sent with no turn, of what the body holds outside its
    /// record: its limiter key and its relay session.
    pub(super) turnless_release: bool,
    pub(super) discharge: Option<Discharge>,
}

/// What `body`, met for `cause`, is owed:
/// - a departure and a reclaim discharge it, forced when it is
///   `Terminating`, after its owed final: the node that wrote the body may
///   have died before the final left. A reclaim sends the rest of what
///   this node composed too: it died before its backup's report;
/// - a reverse flush does so for a `Terminated` body alone: the acting
///   backup still serves one that is ending;
/// - a dead verdict sends the owed final and, while the verdict holds, the
///   turn-less release, and leaves the discharge to the departure;
/// - a ghost is discharged forced, with no final: no node ended it, so its
///   record holds none;
/// - an unclaimed deferred terminal is discharged as a departure discharges
///   it, with no final: its TTL outlived the caller's transaction;
/// - an evicted deferred terminal is owed its turn-less release alone: its
///   TTL outlived the caller's transaction, and its CDR is left to its
///   primary.
pub(super) fn disposition(cause: Cause, body: &Call) -> Disposition {
    let as_found = match body.state {
        CallModelState::Terminating => Discharge::Forced,
        _ => Discharge::AsIs,
    };
    let (owed_final, turnless_release, discharge) = match cause {
        Cause::Departed | Cause::Reclaim => (true, false, Some(as_found)),
        Cause::ReverseFlush if body.state == CallModelState::Terminated => {
            (true, false, Some(Discharge::AsIs))
        }
        Cause::ReverseFlush => (false, false, None),
        Cause::ReadDead { still } => (true, still, None),
        Cause::Ghost => (false, false, Some(Discharge::Forced)),
        Cause::Unclaimed => (false, false, Some(as_found)),
        Cause::Evicted => (false, true, None),
    };
    let unsent = matches!(cause, Cause::Reclaim);
    Disposition { owed_final, unsent, turnless_release, discharge }
}

/// Pay `body`, of the call `guard` holds, what it is owed for `cause` at
/// `now_ms` ([`disposition`]): the owed final first, then the rest of what this
/// node may not have sent, the turn-less release and the discharge; whether it
/// was discharged. Boxed: a body met ended is rare, and the turns that may meet
/// one stay small.
pub(super) fn pay<'a>(
    ctx: &'a Arc<RouterCtx>,
    guard: &'a TurnGuard,
    cause: Cause,
    body: Enveloped,
    now_ms: i64,
) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
    Box::pin(async move {
        let owed = disposition(cause, &body.call);
        pay_undischarged(ctx, &owed, &body.call, now_ms).await;
        let discharge = owed.discharge.and_then(|how| discharge(ctx, guard, body, now_ms, how));
        let discharged = discharge.is_some();
        if let Some(commit) = discharge {
            commit.await;
        }
        discharged
    })
}

/// Pay `body`, whose primary was read dead, `still` as the verdict holds, what
/// it is owed at `now_ms` with no lock taken: its discharge is the departure's.
/// Whether its limiter key was released.
pub(super) async fn pay_read_dead(
    ctx: &Arc<RouterCtx>,
    body: &Call,
    still: bool,
    now_ms: i64,
) -> bool {
    let owed = disposition(Cause::ReadDead { still }, body);
    Box::pin(pay_undischarged(ctx, &owed, body, now_ms)).await
}

/// Pay the evicted `body` what it is owed at `now_ms` with no lock taken: its
/// discharge is its primary's.
pub(super) async fn pay_evicted(ctx: &Arc<RouterCtx>, body: &Call, now_ms: i64) {
    let owed = disposition(Cause::Evicted, body);
    Box::pin(pay_undischarged(ctx, &owed, body, now_ms)).await;
}

/// Pay `body` what it is `owed` at `now_ms` but its discharge; whether its
/// limiter key was released.
async fn pay_undischarged(
    ctx: &Arc<RouterCtx>,
    owed: &Disposition,
    body: &Call,
    now_ms: i64,
) -> bool {
    if owed.owed_final {
        super::owed_final::deliver(ctx, body).await;
    }
    if owed.unsent {
        let seeds = unsent_seeds(body, &ctx.relay_owner.ordinal, now_ms);
        let _ = placed_seeds::seed(ctx, body, seeds).await;
    }
    let released = owed.turnless_release && super::owed_limiter_key::release(ctx, body);
    if owed.turnless_release {
        crate::anchor::release_owed(ctx, body);
    }
    released
}

/// The discharge of `body` off the wire ([`off_wire::Ending::Reached`]),
/// materialised first so `backup_of` resolves and the propagated delete
/// reaches the peer; `None` when the call is already resident.
fn discharge<'a>(
    ctx: &'a Arc<RouterCtx>,
    guard: &'a TurnGuard,
    body: Enveloped,
    now_ms: i64,
    how: Discharge,
) -> Option<impl Future<Output = bool> + Send + 'a> {
    if !ctx.state.materialize_if_absent(body.clone(), MaterialiseOrigin::Reclaim) {
        return None;
    }
    let ending = off_wire::Ending::Reached { body: body.call, forced: how == Discharge::Forced };
    let label = &"the discharge of a body met ended";
    Some(off_wire::end(ctx, guard, ending, off_wire::Caller::Leave, now_ms, label))
}

#[cfg(test)]
mod tests;
