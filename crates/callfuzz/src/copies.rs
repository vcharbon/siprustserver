//! Late copies off a transaction hold: a callee sends its final to the INVITE
//! again 1 s before or after the system's Timer D (non-2xx) or Timer M (2xx)
//! runs out, a caller its INVITE 1 s before Timer I or Timer L runs out, or
//! its ACK of a non-2xx 1 s before or after Timer I (RFC 3261 §17.1.1.2,
//! §17.2.1; RFC 6026 §7.1, §7.2). The system owes an ACK to a final copied
//! before its hold, and nothing to any other copy but a repeat of the final
//! the INVITE took ([`scenario_harness::actor::LateCopy`]).

use scenario_harness::actor::{originating_role, ActorCall, CopySide, LateCopy};

use crate::{FuzzConfig, Rng};

/// The sides of a hold a final or an ACK goes.
const SIDES: [CopySide; 2] = [CopySide::Before, CopySide::After];

/// With `config.copy_pct` percent, one party of `call` sends a late copy: a
/// callee its final, the caller its INVITE or its ACK. Only on a run whose
/// network neither loses, delays nor echoes, as each copy goes 1 s off its
/// hold; never on a call whose party withholds its ACK or PRACK. The draw is
/// named in `notes`.
pub(crate) fn draw(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let faulted = config.lossy || config.echoes;
    if faulted || crate::holds::withheld(call) || call.actors.len() < 2 {
        return;
    }
    if !rng.chance(config.copy_pct) {
        return;
    }
    let caller = originating_role(&call.actors);
    let copy = match rng.below(3) {
        0 => LateCopy::Final(*rng.pick(&SIDES)),
        1 => LateCopy::Invite,
        _ => LateCopy::Ack(*rng.pick(&SIDES)),
    };
    let callees: Vec<usize> =
        (0..call.actors.len()).filter(|&i| call.actors[i].role != caller).collect();
    let idx = match copy {
        LateCopy::Final(_) => callees[rng.below(callees.len() as u64) as usize],
        LateCopy::Invite | LateCopy::Ack(_) => {
            let Some(i) = call.actors.iter().position(|a| a.role == caller) else { return };
            i
        }
    };
    let actor = &mut call.actors[idx];
    actor.answers.late_copy = Some(copy);
    notes.push(format!("copy({}):{}", actor.role, copy.label()));
}
