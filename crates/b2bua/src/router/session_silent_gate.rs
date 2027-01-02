//! The gate of a relay session told silent (`crate::anchor::silent`), ahead of
//! every lookup: the event reaches no rule, and never materialises a call,
//! takes one over or arms a parked one. Under the call's lock, so against no
//! turn of it, a session no call owns is released, as one whose own release
//! was given up; one a call owns is left to that call, which may be held. A
//! node whose records are not all back cannot tell the two apart and releases
//! none: the relay repeats its notice.

use super::process::Gate;
use super::session_gone_gate::dropped;
use super::RouterCtx;
use crate::anchor::{silent, AnchorCommand, Release};
use crate::store::{Enveloped, ReplicaMiss};
use b2bua_sdk::event::CallEvent;

/// Drops a session-silent `event` for `call_ref`, its session released where
/// this node holds its records and no call owns it. Any other event passes.
pub(super) async fn gate(ctx: &RouterCtx, event: &CallEvent, call_ref: &str) -> Gate {
    if !silent::is_silent(event) {
        return Gate::Pass;
    }
    if let (Some(session), Some(relay)) = (silent::of(event), &ctx.anchor) {
        if ctx.readiness.holds_its_records() && !is_owned(ctx, call_ref, session).await {
            tracing::debug!(call_ref, "a silent relay session no call owns released");
            relay.hand_over(AnchorCommand::Release(Release::new(session)));
        }
    }
    dropped(ctx, call_ref)
}

/// Whether a call owns `session`: the one resident here, active, ending or
/// parked, or one this node stores a record of, which another node may serve
/// or this one has not taken up yet.
async fn is_owned(ctx: &RouterCtx, call_ref: &str, session: &str) -> bool {
    let state = &ctx.state;
    if state.is_incarnation(call_ref, session) == Some(true) {
        return true;
    }
    may_be(state.peek_replica(call_ref).await, session)
        || may_be(state.peek_reclaimable(call_ref).await, session)
}

/// Whether the record `read` is of `session`'s call, as one that does not
/// decode may be.
fn may_be(read: Result<(Enveloped, i64), ReplicaMiss>, session: &str) -> bool {
    match read {
        Ok((copy, _)) => copy.call.incarnation() == session,
        Err(ReplicaMiss::Undecodable) => true,
        Err(ReplicaMiss::WrongRole | ReplicaMiss::Absent) => false,
    }
}
