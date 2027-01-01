//! The rule chain of a turn on a worker whose relay secures media: a turn that
//! owes the renewal of a side's keys ([`renewal_owed`]) lands only once the
//! relay renewed them. Its result is discarded, the relay renews the side,
//! awaited within its own bound under the call's lock, and the turn runs
//! again on the call holding the new keys, so what it sends states them. A
//! relay that renews none for a leg to dial has the turn refuse the leg, its
//! caller answered 503; for a party that moved, the call ends.

use std::sync::Arc;

use b2bua_core::anchor::{
    offer_keys_refused, renewal_owed, unrenewed, AnchorSideId, KeysRefused, Renewal, RenewalCause,
    TurnStart,
};
use b2bua_core::caps::Tripped;
use b2bua_core::effects::{HandlerResult, OutboundBody};
use b2bua_sdk::event::CallEvent;
use call::helpers::Resolved;
use call::Call;
use sip_message::SipMessage;

use super::pinned::TurnConfig;
use super::process::{Handled, NotRun};
use super::resolve::Resolution;
use super::RouterCtx;
use crate::anchor::WorkerRelay;
use crate::rule_chain::{rule_chain_turn, TurnInput};
use crate::turn_scope::TurnScope;

/// The renewals one turn may owe: a leg to dial, then a move of each side.
const RENEWALS_A_TURN: usize = 3;

/// A turn whose result is discarded, and the renewal it owes before it runs
/// again on `call`, the one it started from.
pub(super) struct Owing {
    call: Call,
    resolved: Resolved,
    owed: Renewal,
}

/// Run the rules of `input` on `call` once; a turn that owes a renewal is not
/// its result but what [`renewed`] runs again. Only a call with a secured side
/// is copied for that, and one whose turn is on no message, as the answer
/// that applies a route is; a message that had a plain call dial a secured
/// party would end it.
pub(super) fn run_rules(
    ctx: &RouterCtx,
    config: &TurnConfig<'_>,
    call: Call,
    input: TurnInput<'_>,
    turn: &mut TurnScope,
) -> Handled {
    let framework = ctx.framework_under(config);
    let keyed = ctx.anchor.as_ref().filter(|relay| relay.keys().is_some());
    let started = keyed.and_then(|relay| Some((relay, TurnStart::of(&call)?)));
    let Some((relay, start)) = started else {
        return Handled::Ran(rule_chain_turn(&framework, call, input, turn));
    };
    let is_message = matches!(input.event, CallEvent::Sip { .. });
    let kept = (start.is_secured() || !is_message).then(|| (call.clone(), input.resolved.clone()));
    let refusal = refusal_due(&call, &input);
    let ran = rule_chain_turn(&framework, call, input, turn);
    let owed = ran.as_ref().ok().and_then(|ran| renewal_owed(&start, &ran.call));
    match (owed, kept) {
        (None, _) => {
            count_refused_offer(relay, refusal, &ran);
            Handled::Ran(ran)
        }
        (Some(owed), Some((call, resolved))) => {
            let owing = Box::new(Owing { call, resolved, owed });
            Handled::Not(NotRun::Unrenewed(Some(owing)))
        }
        (Some(_), None) => Handled::Not(NotRun::Unrenewed(None)),
    }
}

/// The turn of `owing` on `event`, resolved as `res`, run again once the
/// relay renewed what it owes, and again for what that run owes.
pub(super) async fn renewed(
    ctx: &Arc<RouterCtx>,
    mut owing: Owing,
    (event, res, matched_client_txn): (&CallEvent, &Resolution, bool),
    now_ms: i64,
    turn: &mut TurnScope,
) -> Handled {
    for _ in 0..RENEWALS_A_TURN {
        let Some(relay) = ctx.anchor.as_ref() else { break };
        super::notes::drain_discarded(ctx, turn);
        *turn = TurnScope::of(ctx.id_gen.turn()).with_faults(ctx.wire_faults.snapshot());
        let Owing { mut call, resolved, owed } = owing;
        let made = relay.renew(&mut call, &owed).await;
        let refused = match (made, owed.cause) {
            (Ok(()), _) => false,
            (Err(_), RenewalCause::Dialled) => true,
            (Err(_), RenewalCause::Moved) => break,
        };
        let call_ref = call.call_ref.clone();
        let input = TurnInput {
            event,
            call_ref: &call_ref,
            source_leg_id: &res.source_leg_id,
            direction: res.direction,
            resolved,
            matched_client_txn,
            now_ms,
            owners: ctx.owners(&call_ref),
        };
        let config = ctx.config_of(&call).unwrap_or(TurnConfig::Node(&ctx.config));
        if refused {
            unrenewed(&mut call);
            let framework = ctx.framework_under(&config);
            return Handled::Ran(rule_chain_turn(&framework, call, input, turn));
        }
        match run_rules(ctx, &config, call, input, turn) {
            Handled::Not(NotRun::Unrenewed(Some(next))) => owing = *next,
            ran => return ran,
        }
    }
    Handled::Not(NotRun::Unrenewed(None))
}

/// Why the offer of `input`, received on `call` inside a dialog, is to be
/// refused for its media keys, and the side it came on.
fn refusal_due(call: &Call, input: &TurnInput<'_>) -> Option<(AnchorSideId, KeysRefused)> {
    let CallEvent::Sip { message, .. } = input.event else { return None };
    let SipMessage::Request(req) = message.as_ref() else { return None };
    offer_keys_refused(call, input.source_leg_id, req)
}

/// Count on `relay` the offer `ran` refused as `due`: the turn answered 488
/// for that reason.
fn count_refused_offer(
    relay: &WorkerRelay,
    due: Option<(AnchorSideId, KeysRefused)>,
    ran: &Result<HandlerResult, Tripped>,
) {
    let (Some((side, why)), Ok(ran)) = (due, ran) else { return };
    let refused = ran.effects.outbound.iter().any(|sent| match &sent.body {
        OutboundBody::Response(resp) => resp.status() == 488 && resp.reason() == why.reason(),
        _ => false,
    });
    if refused {
        relay.queue().count_keys_refused(side, why);
    }
}
