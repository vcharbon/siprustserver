//! The rule chain of a turn on a worker whose relay secures media: a turn that
//! owes the renewal of a side's keys ([`renewal_owed`]) lands only once the
//! relay renewed them. Its result is discarded, the relay renews the side,
//! awaited within its own bound under the call's lock, and the turn runs
//! again on the call holding the new keys, so what it sends states them. A
//! relay that renews none for a leg to dial has the turn refuse the leg, its
//! caller answered 503; for a party that moved, the call ends.

use std::sync::Arc;

use b2bua_core::anchor::{renewal_owed, unrenewed, RenewalCause};
use call::Call;

use super::pinned::TurnConfig;
use super::process::{Handled, NotRun};
use super::RouterCtx;
use crate::rule_chain::{rule_chain_turn, TurnInput};
use crate::turn_scope::TurnScope;

/// The renewals one turn may owe: a leg to dial, then a move of each side.
const RENEWALS_A_TURN: usize = 3;

/// Run the rules of `input` on `call`, the renewals its turn owes made first.
pub(super) async fn run_rules(
    ctx: &Arc<RouterCtx>,
    config: &TurnConfig<'_>,
    mut call: Call,
    input: TurnInput<'_>,
    turn: &mut TurnScope,
) -> Handled {
    let framework = ctx.framework_under(config);
    let keyed = ctx.anchor.as_ref().filter(|relay| relay.keys().is_some());
    let Some(relay) = keyed.filter(|_| b2bua_core::anchor::anchor_of(&call).is_some()) else {
        return Handled::Ran(rule_chain_turn(&framework, call, input, turn));
    };
    for _ in 0..RENEWALS_A_TURN {
        let ran = rule_chain_turn(&framework, call.clone(), again(&input), turn);
        let owed = ran.as_ref().ok().and_then(|ran| renewal_owed(&call, &ran.call));
        let Some(owed) = owed else { return Handled::Ran(ran) };
        super::notes::drain_discarded(ctx, turn);
        *turn = TurnScope::of(ctx.id_gen.turn()).with_faults(ctx.wire_faults.snapshot());
        match (relay.renew(&mut call, &owed).await, owed.cause) {
            (Ok(()), _) => {}
            (Err(_), RenewalCause::Dialled) => {
                unrenewed(&mut call);
                return Handled::Ran(rule_chain_turn(&framework, call, input, turn));
            }
            (Err(_), RenewalCause::Moved) => return Handled::Not(NotRun::Unrenewed),
        }
    }
    Handled::Not(NotRun::Unrenewed)
}

/// `input`, for another run of its turn.
fn again<'a>(input: &TurnInput<'a>) -> TurnInput<'a> {
    TurnInput { resolved: input.resolved.clone(), owners: input.owners.clone(), ..*input }
}
