//! The dialog gate's shell (ADR-0041): the verdict is the core's
//! ([`b2bua_core::dialog_gate`]); here a refused request is answered — 481,
//! 500, 200 (an OPTIONS stating what this stack supports, §11.2), 487, 420
//! (an option tag required that this stack does not understand, §8.2.2.3) or
//! 400 (a REFER without exactly one Refer-To value, RFC 3515 §2.4.2) or 422
//! (a session interval below its floor, RFC 4028 §8.1) or 488 (a description
//! past its bound, RFC 3261 §21.4.26), each under the call's stated headers — and whether another owner served
//! the call is read off this node's topology for the ACK the verdict asks it
//! of. An ACK that proves nothing on a call no other owner served has a metric,
//! and so has a 2xx to an INVITE whose round ended; a 1xx to a leg's dialling
//! INVITE past its non-2xx final has none. Each is a message of the call's
//! window all the same (ADR-0057 §1).

use call::helpers::Resolved;
use call::Call;
use sip_ids::TurnIds;
use sip_message::{Method, PastDescription, SipMessage, SipResponse};

use super::resolve::Resolution;
use super::responses::{
    build_200, build_200_advertising, build_400, build_420, build_422, build_481, build_487,
    build_488, build_bare_500,
};
use super::RouterCtx;
use b2bua_core::dialog_gate::{verdict, Verdict};
use b2bua_sdk::event::CallEvent;

pub(super) use b2bua_core::dialog_gate::note_in_order;

/// Why a description cannot be used.
#[derive(Clone, Copy, Debug)]
pub(super) enum Unusable {
    /// It passes this part of its bound.
    PastBound(PastDescription),
    /// It breaks the negotiation of its party's media keys.
    #[cfg(feature = "media")]
    KeysRefused(b2bua_core::anchor::KeysRefused),
    /// Its party moved, and the relay renewed no key to answer it with.
    #[cfg(feature = "media")]
    KeysNotRenewed,
}

/// What the gate made of an event.
pub(super) enum Gate {
    /// The event reaches the rules, its message resolved.
    Pass(Resolved),
    /// A request answered here, with its answer (none for an ACK) for the
    /// caller to send through the call's outbox, and the dialog it was taken
    /// in order on, if any.
    Answered { answer: Option<Box<SipResponse>>, in_order: Option<Resolved> },
    /// A message carrying a description that cannot be used and that nothing
    /// can refuse: it reaches no rule, and the call ends.
    EndsCall(Unusable),
    /// A response that answers nothing of this stack's, dropped unread.
    Dropped,
    /// A response owed nothing, dropped unread and unanswered: a 2xx to an
    /// INVITE whose round ended (RFC 6026 §7.2), or a 1xx to a leg's dialling
    /// INVITE past its non-2xx final (RFC 3261 §12.3).
    Absorbed,
}

/// Resolve `event` on `call` (its source leg `res.source_leg_id`), answering a
/// refused request. A 481 to a request with no To-tag carries one drawn from
/// the turn's `ids` (RFC 3261 §8.2.6.2).
pub(super) fn admit(
    ctx: &RouterCtx,
    call: &Call,
    event: &CallEvent,
    res: &Resolution,
    ids: &mut TurnIds,
) -> Gate {
    let leg_id = res.source_leg_id.as_str();
    let served = || copy_served(ctx, call);
    let refused = match verdict(call, leg_id, event, &ctx.config, served) {
        Verdict::Pass(resolved) => return Gate::Pass(resolved),
        Verdict::EndsCall(past) => {
            ctx.metrics.record_description_past_bound(past);
            return Gate::EndsCall(Unusable::PastBound(past));
        }
        #[cfg(feature = "media")]
        Verdict::KeysRefused(why) => return Gate::EndsCall(Unusable::KeysRefused(why)),
        Verdict::Stray => return Gate::Dropped,
        Verdict::RoundEnded => {
            ctx.metrics.bump_late_2xx_dropped();
            return Gate::Absorbed;
        }
        Verdict::LateProvisional => return Gate::Absorbed,
        Verdict::Drop => return Gate::Answered { answer: None, in_order: None },
        Verdict::UnexplainedAck => {
            ctx.metrics.bump_unexplained_ack();
            return Gate::Answered { answer: None, in_order: None };
        }
        refused => refused,
    };
    let in_order = refused.in_order().cloned();
    let CallEvent::Sip { message, src, .. } = event else { return Gate::Dropped };
    let SipMessage::Request(req) = message.as_ref() else { return Gate::Dropped };
    let answer = match refused {
        // An OPTIONS 200 states what this stack supports (§11.2).
        Verdict::Absorbed(_) if *req.method() == Method::Options => {
            build_200_advertising(req, &ctx.config.node_capabilities)
        }
        Verdict::Absorbed(_) => build_200(req),
        Verdict::Terminated(_) => build_487(req),
        Verdict::BadExtension(unsupported) => build_420(req, &unsupported, None),
        Verdict::BadRequest => build_400(req),
        Verdict::IntervalTooSmall(floor) => build_422(req, floor),
        Verdict::DescriptionTooLarge(past) => {
            ctx.metrics.record_description_past_bound(past);
            build_488(req, past)
        }
        Verdict::OutOfOrder => build_bare_500(req),
        #[cfg(feature = "media")]
        Verdict::KeysRefused(_) => return Gate::Dropped,
        Verdict::NoDialog
        | Verdict::Pass(_)
        | Verdict::EndsCall(_)
        | Verdict::Drop
        | Verdict::UnexplainedAck
        | Verdict::Stray
        | Verdict::RoundEnded
        | Verdict::LateProvisional => {
            let minted = req.to().tag().is_none().then(|| ids.new_tag());
            build_481(req, minted.as_deref())
        }
    };
    // A request whose lines no response can echo is answered with none.
    let Ok(mut answer) = answer else { return Gate::Answered { answer: None, in_order } };
    // An in-call answer is a message of the leg it resolved to: it takes the
    // call's stated headers.
    for skipped in crate::rules::stated_headers::stamp_response(call, leg_id, &mut answer) {
        let detail = format!("stated header: {skipped}");
        crate::model_invariants::stated_text_skipped(&ctx.metrics, call, &detail);
    }
    ctx.rewrite_answer(call, req, *src, &mut answer);
    Gate::Answered { answer: Some(Box::new(answer)), in_order }
}

/// Whether a copy served `call` ([`crate::store::CallTopology::copy_served`],
/// read on this node). Only then is an ACK of an INVITE the record holds no
/// final sent for evidence (ADR-0055 §4).
fn copy_served(ctx: &RouterCtx, call: &Call) -> bool {
    let this = &ctx.relay_owner.ordinal;
    ctx.state.topology(&call.call_ref).is_some_and(|t| t.copy_served(this))
}
