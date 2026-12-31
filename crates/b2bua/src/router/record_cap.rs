//! The record-size cap (ADR-0057): the record a turn lands, its encoded body
//! and its index keys as its write carries them ([`crate::store::Measured`]), past
//! `B2BUA_CAP_RECORD_BYTES` trips the turn before the write: the turn's
//! record is neither stored nor replicated, and its effects never leave.
//! Only a write of a live call is held to it: a quiet turn writes nothing, and
//! a reaper verdict's turn and the turns of a call going away run with the cap
//! off, as with the collection caps. So does the turn of a BYE, which ends
//! its dialog whatever the call holds (RFC 3261 §15): a teardown is never
//! refused, also when the call goes on without the leg it ends. One turn of a
//! call going away is held, to twice the cap, which a replication frame still
//! carries: that of a provisional or a 2xx to an INVITE, which may open a
//! dialog under a tag of any length. The record a
//! request refused before the rules leaves is held as a live call's write is
//! ([`super::refused_request`]), a BYE naming no dialog included; on a call
//! going away, whose teardown such a request never fails, its entry on the ring
//! is kept only while the record [`holds_going_away`]. What the other turns of
//! a call going away add is bounded without the cap: the requests of its
//! dialogs are answered before the rules, a final settles one transaction, and
//! a fire carries nothing of a peer's. A record
//! past the cap is thus stored by such a turn, by the union of two diverged
//! copies, or on a node whose cap is lower than the writer's (a takeover, a
//! reclaim); the call's next held write trips and ends it. A held write's
//! size is read against the cap (`b2bua_cap_peak`), counted near past half
//! of it (`b2bua_cap_near_total`) and observed in `b2bua_call_record_bytes`.

use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState};
use sip_message::{Method, SipMessage};

use super::RouterCtx;
use crate::caps::Tripped;
use crate::config::Cap;
use crate::store::Measured;

/// `call`, the record a turn on `trigger` lands, held to the record-size cap
/// when the turn `writes` it, as a live call or as one going away that took an
/// answer to an INVITE: `Err` past what holds it, the record read no further;
/// the measured record when held, for the write to carry; `None` when the cap
/// is off for the turn.
pub(super) fn hold(
    ctx: &RouterCtx,
    call: &Call,
    writes: bool,
    trigger: Option<&CallEvent>,
) -> Result<Option<Measured>, Tripped> {
    if !writes || is_verdict(trigger) || is_bye(trigger) {
        return Ok(None);
    }
    let going_away = match call.state {
        CallModelState::Active => false,
        CallModelState::Terminating
            if answers_an_invite(trigger) && was_going_away(ctx, &call.call_ref) =>
        {
            true
        }
        CallModelState::Terminating | CallModelState::Terminated => return Ok(None),
    };
    let limit = if going_away { going_away_limit(ctx) } else { ctx.config.caps.record_bytes };
    let measured = ctx.state.measure(call, limit);
    let bytes = measured.bytes();
    if bytes > limit {
        return Err(Tripped { cap: Cap::RecordBytes, verdict: going_away });
    }
    if going_away {
        return Ok(Some(measured));
    }
    if bytes > limit / 2 {
        ctx.metrics.record_cap_near(Cap::RecordBytes);
    }
    ctx.metrics.record_cap_reading(Cap::RecordBytes, bytes, 0);
    ctx.metrics.observe_call_record_bytes(bytes);
    Ok(Some(measured))
}

/// Whether the record of `call`, going away, is within what holds it there.
pub(super) fn holds_going_away(ctx: &RouterCtx, call: &Call) -> bool {
    let limit = going_away_limit(ctx);
    ctx.state.measure(call, limit).bytes() <= limit
}

/// The most a record of a call going away takes: twice the cap.
fn going_away_limit(ctx: &RouterCtx) -> u64 {
    ctx.config.caps.record_bytes.saturating_mul(2)
}

/// Whether `trigger` is a reaper verdict.
fn is_verdict(trigger: Option<&CallEvent>) -> bool {
    matches!(trigger, Some(CallEvent::InternalEvent { topic, .. })
        if topic == crate::reaper_verdict::REAPER_TOPIC)
}

/// Whether the call `call_ref` was going away before this turn: the turn that
/// begins a teardown is never held, or its BYEs would not leave.
fn was_going_away(ctx: &RouterCtx, call_ref: &str) -> bool {
    ctx.state.peek(call_ref).is_some_and(|held| held.state != CallModelState::Active)
}

/// Whether `trigger` is a provisional or a 2xx to an INVITE: what may open a
/// dialog (RFC 3261 §12.1.2, §13.2.2.4).
fn answers_an_invite(trigger: Option<&CallEvent>) -> bool {
    let Some(CallEvent::Sip { message, .. }) = trigger else { return false };
    matches!(message.as_ref(), SipMessage::Response(r)
        if r.status() < 300 && *r.cseq().method() == Method::Invite)
}

/// Whether `trigger` is a BYE request.
fn is_bye(trigger: Option<&CallEvent>) -> bool {
    let Some(CallEvent::Sip { message, .. }) = trigger else { return false };
    matches!(message.as_ref(), SipMessage::Request(r) if *r.method() == Method::Bye)
}
