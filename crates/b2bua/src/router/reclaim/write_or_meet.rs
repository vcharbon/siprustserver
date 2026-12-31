//! The one write of a live call's record, a turn's or a reclaim's
//! announcement: it is stored, or it gives way to the write the call's backup
//! stored meanwhile and the two copies meet.

use std::sync::Arc;

use call::Call;

use super::super::{ReplCommand, RouterCtx};
use crate::store::{LockHeld, Measured, StoreError};

/// Write the resident `call`, whose lock is `held`, carrying the body `measured`
/// built, unless its backup's stored write, its ending included, is past the
/// live copy ([`write_unless_backup_wrote`]). The two then meet ahead of the
/// call's next turn ([`super::meet_ahead`]), or on one asked for here
/// ([`ReplCommand::ReclaimCall`]), which the readmission gate may hold: a write
/// a bootstrap scan stored draws no other command. `Ok` says whether the write
/// was logged.
///
/// [`write_unless_backup_wrote`]: crate::store::CallState::write_unless_backup_wrote
pub(in crate::router) fn write_or_meet(
    ctx: &RouterCtx,
    held: &impl LockHeld,
    call: impl Into<Arc<Call>>,
    measured: Option<Measured>,
) -> Result<bool, StoreError> {
    let call = call.into();
    let written = ctx.state.write_unless_backup_wrote(held, Arc::clone(&call), measured);
    if written.is_err() {
        let call_ref = &call.call_ref;
        tracing::info!(
            node = observe::node(),
            call_ref,
            "a write of the call gives way to the one its backup made meanwhile"
        );
        if let Some(fence) = &ctx.thaw {
            fence.overtaken(call_ref);
        }
        if let Some(router) = &ctx.repl_tx {
            let _ = router.send(ReplCommand::ReclaimCall(call_ref.clone()));
        }
    }
    written
}
