//! The resident call whose record reads ended: the turn that ended it wrote
//! the record and was cut short, by a panic or an abort, before it released
//! the call (ADR-0020 X6). No rule ends an ended call again, so what that turn
//! still owed is done here from the record: the final the caller may not have
//! been sent, the release of the limiter key and of the relay session, the
//! delete and the teardown. Its CDR was written with the record, unless its
//! write is what failed.

use std::sync::Arc;

use call::{Call, CallModelState};

use super::departure::primary_departed;
use super::release::{release_call, ReleaseKind};
use super::{owed_final, RouterCtx};

/// Release `call_ref` when its resident record reads ended; `false` when it
/// is live, or not resident. The caller holds the per-call lock, so the turn
/// that ended the call is over.
pub(super) async fn release_if_ended(ctx: &Arc<RouterCtx>, call_ref: &str) -> bool {
    let Some(call) = ctx.state.peek(call_ref) else { return false };
    if call.state != CallModelState::Terminated {
        return false;
    }
    tracing::error!(%call_ref, "the turn that ended the call was cut short: released");
    owed_final::deliver(ctx, call_ref, &call).await;
    release_ended(ctx, call_ref, &call).await;
    true
}

/// Release `call_ref`, whose resident record `call` reads ended: its limiter
/// key, its relay session and the call, deleted at its backup too; a takeover
/// copy whose primary lives leaves here only, its primary owing the rest.
pub(super) async fn release_ended(ctx: &Arc<RouterCtx>, call_ref: &str, call: &Call) {
    if ctx.state.is_takeover(call_ref) && !primary_departed(ctx, call_ref) {
        release_call(ctx, call_ref, ReleaseKind::SelfRelease { ended: true }).await;
        return;
    }
    ctx.limiter.release(call.limiter.key());
    crate::anchor::release_owed(ctx, call);
    ctx.state.log_delete(call_ref);
    release_call(ctx, call_ref, ReleaseKind::Terminated).await;
}
