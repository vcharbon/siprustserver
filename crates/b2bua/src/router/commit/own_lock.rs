//! A commit lands the call whose lock its turn holds: the guard it was handed
//! names that call.

use call::Call;

use super::super::RouterCtx;
use crate::store::TurnGuard;
use crate::turn_notes::{Defect, LANDS_UNDER_ITS_LOCK};

/// Whether `call` may land under `guard`. A guard of another call is a defect
/// of the model ([`crate::model_invariants::defect`]), counted, and its commit
/// is refused: a turn of `call` may be landing at the same time.
pub(super) fn holds(ctx: &RouterCtx, guard: &TurnGuard, call: &Call) -> bool {
    if guard.call_ref() == call.call_ref {
        return true;
    }
    let detail = format!("{} commits under the lock of {}", call.call_ref, guard.call_ref());
    let call = Box::new(call.clone());
    crate::model_invariants::defect(
        &ctx.metrics,
        &Defect { name: LANDS_UNDER_ITS_LOCK, detail, call },
    );
    false
}

#[cfg(test)]
mod tests;
