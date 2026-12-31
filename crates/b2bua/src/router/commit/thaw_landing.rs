//! A turn whose call the thaw fence holds when it commits (ADR-0045 item 12)
//! lands once the call's backup caught up, and lands nothing when the backup
//! wrote the call since the turn read it: the backup served the call
//! meanwhile, its write is the record, and the meeting it queued takes that
//! write whole, as though the turn had not run. Landed, the turn would make
//! the two copies diverge, and the meeting would end the call. A turn of a
//! call the fence rechecks once caught up reads the stored record the same
//! way: the copies met at its start ([`super::super::reclaim::meet_ahead`]),
//! and the backup may have written since. The request a turn landing
//! nothing took is let go ([`let_go`]): the met call serves its next copy; the timer
//! whose fire it took stays on the live copy's ledger, which that meeting arms
//! ([`super::super::reclaim::meet_live`]). The
//! discharge of a call a stuck poll holds is never held: it is the process's
//! bounded exit (ADR-0057 §6).

use b2bua_sdk::event::CallEvent;

use super::super::one_owner::let_go;
use super::super::RouterCtx;

/// Whether a turn of `call_ref` reads the call's stored record before it
/// lands: the fence holds or rechecks the call, and no stuck poll's
/// discharge holds it.
pub(super) fn reads_the_store(ctx: &RouterCtx, call_ref: &str) -> bool {
    ctx.thaw.as_ref().is_some_and(|fence| {
        !ctx.state.is_discharging(call_ref)
            && (fence.holds_effects(call_ref) || fence.rechecks(call_ref))
    })
}

/// Wait, when the fence holds `call_ref`, until it no longer does; `true`
/// when the call's backup then wrote it past the live copy the turn read
/// ([`ThawFence::backup_wrote_since`](crate::repl::ThawFence)), so the turn
/// lands nothing. `false` at once for a call that does not
/// [`reads_the_store`]. The call stays rechecked until [`records`].
pub(super) async fn superseded(ctx: &RouterCtx, call_ref: &str) -> bool {
    let Some(fence) = &ctx.thaw else { return false };
    if !reads_the_store(ctx, call_ref) {
        return false;
    }
    let held = fence.holds_effects(call_ref);
    let Some(read) = ctx.state.topology(call_ref) else { return false };
    if held {
        fence.cleared(call_ref).await;
    }
    let wrote = fence.backup_wrote_since(call_ref, read.bak_gen).await;
    if wrote {
        tracing::info!(
            node = observe::node(),
            call_ref,
            "thaw: a turn lands nothing; the call's backup wrote it meanwhile"
        );
    }
    wrote
}

/// A turn of `call_ref` that [`superseded`] checked and let land is about to
/// write or end the call's record: the call is rechecked no longer. Never of a
/// turn that read no store, nor of one that leaves the record as it is: it
/// writes nothing a takeover copy could stand down on, so the copy may write
/// again, and the next turn meets that write first.
pub(super) fn records(ctx: &RouterCtx, call_ref: &str) {
    if let Some(fence) = &ctx.thaw {
        fence.recheck_passed(call_ref);
    }
}

/// Let go of the request `trigger` carries, as of a message left to another worker
/// ([`let_go`]).
pub(super) async fn relinquish(ctx: &RouterCtx, trigger: Option<&CallEvent>) {
    if let Some(event) = trigger {
        let_go(ctx, event).await;
    }
}
