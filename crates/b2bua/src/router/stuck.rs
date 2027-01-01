//! The call a stuck poll holds (ADR-0057 §6): its turn may never return, so the
//! exit discharges the record as the store holds it. The input the record
//! carries is then never run again, by the backup's takeover or by this
//! node's reclaim after its restart.

use std::sync::Arc;

use call::CallModelState;

use super::cut_short::release_ended;
use super::{off_wire, RouterCtx};
use crate::dispatch::Fenced;

/// Discharge `call_ref` at `now_ms`, its parties left connected: no rule runs
/// and nothing is sent to them. A live record is forced terminal through the
/// one enforcement path: its CDR, the release of its limiter key (owed whatever
/// the record says: the stuck turn may have sent an admit), the delete, the
/// backup's copy included. A record the stuck turn already landed terminated
/// wrote its CDR then: its key and its relay session are released and the call
/// deleted as it stands, a takeover copy whose primary lives released here
/// only. Every delete written states the discharge, so the peer applying it
/// refuses the call's identity for
/// [`DISCHARGED_WINDOW`](crate::repl::DISCHARGED_WINDOW). `true` when the call
/// was resident and no longer is. The per-call lock stays with the stuck turn,
/// whose body is `fenced` off, and the discharge runs in its place
/// ([`CallState::in_place_of_the_stuck_turn`]).
///
/// [`CallState::in_place_of_the_stuck_turn`]: crate::store::CallState::in_place_of_the_stuck_turn
pub(crate) async fn discharge_stuck(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    fenced: Fenced,
    now_ms: i64,
) -> bool {
    let Some(mut call) = ctx.state.peek(call_ref) else {
        return false;
    };
    tracing::error!(%call_ref, "the call a stuck poll holds: discharged");
    let guard = ctx.state.in_place_of_the_stuck_turn(call_ref, &fenced);
    ctx.state.mark_discharging(&guard);
    if call.state == CallModelState::Terminated {
        release_ended(ctx, &guard, &call).await;
    } else {
        call.limiter.owe_release();
        let label = &"the discharge of a call a stuck poll holds";
        let ending = off_wire::Ending::Forced { before: &call };
        off_wire::end(ctx, &guard, ending, off_wire::Caller::Leave, now_ms, label).await;
    }
    !ctx.state.contains(call_ref)
}
