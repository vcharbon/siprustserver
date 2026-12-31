//! What RFC 3262 still owes a message whose session description passes its
//! bound, no rule having read it ([`crate::dialog_gate::Verdict::EndsCall`]):
//! the PRACK of a reliable provisional (§4), and the 200 of a PRACK that
//! names one shown (§3). The call ends either way.

use b2bua_sdk::event::CallEvent;
use call::helpers::PrackDisposition;
use call::Call;
use sip_message::{Method, SipRequest};

use crate::config::B2buaConfig;
use crate::effects::{HandlerEffects, HandlerResult};
use crate::owners::Owners;
use crate::rules::actions::{ActionExecutor, Owed, Settle};
use crate::turn_scope::TurnScope;

/// `call` once it took the reliable provisional `event` brings on
/// `source_leg_id`, if it is one: its early dialog recorded and its PRACK
/// sent, rejecting the offer it made, where the ending's CANCEL follows it.
/// `call` unchanged for any other event.
pub fn pracked(
    mut call: Call,
    event: &CallEvent,
    source_leg_id: &str,
    config: &B2buaConfig,
    owners: &Owners,
    (turn, now_ms): (&mut TurnScope, i64),
) -> HandlerResult {
    let mut effects = HandlerEffects::new();
    let mut exec = ActionExecutor { config, owners, turn, now_ms };
    let fx = &mut effects;
    if exec.take_reliable_provisional(&mut call, fx, event, source_leg_id).is_some() {
        exec.settle_owed_pracks(&mut call, fx, Owed::Leg(source_leg_id), Settle::Ending);
    }
    HandlerResult { call, effects }
}

/// Whether `req` is a PRACK naming a provisional this stack showed in its
/// dialog and its party has not acknowledged: it draws a 2xx, whatever
/// becomes of the call.
pub fn acknowledges(call: &Call, req: &SipRequest) -> bool {
    if *req.method() != Method::Prack {
        return false;
    }
    let (Some(tag), Some(rack)) = (req.to().tag(), crate::rules::rack_tokens(req)) else {
        return false;
    };
    call::helpers::prack_disposition(call, tag, rack, None) != PrackDisposition::Refuse481
}
