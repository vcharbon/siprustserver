//! The record-size cap (ADR-0057): the record a turn lands, its encoded body
//! and its index keys as its write carries them ([`crate::store::Measured`]), past
//! `B2BUA_CAP_RECORD_BYTES` trips the turn before the write: the turn's
//! record is neither stored nor replicated, and its effects never leave.
//! Only a write of a live call is held: a quiet turn writes nothing, and a
//! reaper verdict's turn and the turns of a call going away run with the cap
//! off, as with the collection caps. So does the turn of a BYE, which ends
//! its dialog whatever the call holds (RFC 3261 §15): a teardown is never
//! refused, also when the call goes on without the leg it ends. The record a
//! request refused before the rules leaves is held as a live call's write is
//! ([`super::refused_request`]), a BYE naming no dialog included. A record
//! past the cap is thus stored by such a turn, by the union of two diverged
//! copies, or on a node whose cap is lower than the writer's (a takeover, a
//! reclaim); the call's next held write trips and ends it. A held write's
//! size is read against the cap (`b2bua_cap_peak`), counted near past half
//! of it (`b2bua_cap_near_total`) and observed in `b2bua_call_record_bytes`.

use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::{Method, SipMessage};

use super::RouterCtx;
use crate::caps::Tripped;
use crate::config::Cap;
use crate::store::Measured;

/// `call`, the record a turn on `trigger` lands, held to the record-size cap
/// when the turn writes it as a live call (`writes_live`): `Err` past the
/// cap, the record read no further than it; the measured record when held, for
/// the write to carry; `None` when the cap is off for the turn.
pub(super) fn hold(
    ctx: &RouterCtx,
    call: &Call,
    writes_live: bool,
    trigger: Option<&CallEvent>,
) -> Result<Option<Measured>, Tripped> {
    if !writes_live || is_verdict(trigger) || is_bye(trigger) {
        return Ok(None);
    }
    let limit = ctx.config.caps.record_bytes;
    let measured = ctx.state.measure(call, limit);
    let bytes = measured.bytes();
    if bytes > limit {
        return Err(Tripped { cap: Cap::RecordBytes, verdict: false });
    }
    if bytes > limit / 2 {
        ctx.metrics.record_cap_near(Cap::RecordBytes);
    }
    ctx.metrics.record_cap_reading(Cap::RecordBytes, bytes, 0);
    ctx.metrics.observe_call_record_bytes(bytes);
    Ok(Some(measured))
}

/// Whether `trigger` is a reaper verdict.
fn is_verdict(trigger: Option<&CallEvent>) -> bool {
    matches!(trigger, Some(CallEvent::InternalEvent { topic, .. })
        if topic == crate::reaper_verdict::REAPER_TOPIC)
}

/// Whether `trigger` is a BYE request.
fn is_bye(trigger: Option<&CallEvent>) -> bool {
    let Some(CallEvent::Sip { message, .. }) = trigger else { return false };
    matches!(message.as_ref(), SipMessage::Request(r) if *r.method() == Method::Bye)
}
