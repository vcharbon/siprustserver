//! A turn whose call the thaw fence holds when it commits (ADR-0045 item 12)
//! lands once the call's backup caught up, and lands nothing when the backup
//! wrote the call since the turn read it: the backup served the call
//! meanwhile, its write is the record, and the meeting it queued takes that
//! write whole, as though the turn had not run. Landed, the turn would make
//! the two copies diverge, and the meeting would end the call. A turn of a
//! call the fence rechecks once caught up reads the stored record the same
//! way, whatever ran it ahead of that meeting. The discharge of a call a
//! stuck poll holds is never held: it is the process's bounded exit
//! (ADR-0057 §6).

use super::super::RouterCtx;

/// Wait, when the fence holds `call_ref`, until it no longer does; `true`
/// when the call's stored record then carries a write of its backup past the
/// live copy the turn read, so the turn lands nothing.
pub(super) async fn superseded(ctx: &RouterCtx, call_ref: &str) -> bool {
    let Some(fence) = &ctx.thaw else { return false };
    if ctx.state.is_discharging(call_ref) {
        return false;
    }
    let held = fence.holds_effects(call_ref);
    if !held && !fence.rechecks(call_ref) {
        return false;
    }
    let Some(read) = ctx.state.topology(call_ref) else { return false };
    if held {
        fence.cleared(call_ref).await;
    }
    let stored = ctx.state.peek_reclaimable_raw(call_ref).await;
    let wrote =
        stored.and_then(|(copy, _)| copy.topology).is_some_and(|t| t.bak_gen > read.bak_gen);
    if wrote {
        tracing::info!(
            node = observe::node(),
            call_ref,
            "thaw: a turn lands nothing; the call's backup wrote it meanwhile"
        );
    } else {
        fence.recheck_passed(call_ref);
    }
    wrote
}
