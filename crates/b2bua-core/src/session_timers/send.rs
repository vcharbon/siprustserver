//! What the messages a turn sends state of the session timers its call runs
//! (ADR-0094), written on each as the turn lands.
//!
//! Every session-timer line a message copied from another leg goes. On a leg
//! that runs a timer each request names `timer` in `Supported`, an ACK and a
//! CANCEL aside, an INVITE and an UPDATE ask the leg's own interval, and the
//! first 2xx to an INVITE or an UPDATE of the party's settles the session
//! ([`super::settle`]). An UPDATE of the early dialog, sent or answered, starts
//! no session and states none (RFC 4028 §7.4).
//!
//! A 422 one party answers another's request with refuses an interval that
//! other never asked: it reads `500`, with a `Retry-After` inside a dialog, and
//! the next request asks the floor the 422 stated.

use call::helpers::{find_leg, restate_retained, update_leg};
use call::{Call, LegSessionTimer};
use sip_message::generators::{self, SessionTimerLines};
use sip_message::header::HeaderName;
use sip_message::{Method, SipHeader, SipRequest, SipResponse};

use super::{disarm_ended, machine, runs_own, settle, withdrawn};
use crate::effects::{HandlerEffects, HandlerResult, OutboundBody, OutboundSipEffect, Provenance};
use crate::rules::relay::{apply_withheld_option_tags, TIMER};

/// The `Retry-After`, in seconds, of the 500 that stands for a relayed 422.
const RETRY_AFTER_422: &str = "1";

/// `result` with its messages stating the timers its call runs and no other,
/// the copies the call retains of them restated alike, and the sessions their
/// 2xx settle running from `now_ms`. A call that runs none is left as it is.
pub(crate) fn state_own(mut result: HandlerResult, now_ms: i64) -> HandlerResult {
    if !runs_own(&result.call) {
        return result;
    }
    let mut outbound = std::mem::take(&mut result.effects.outbound);
    for effect in &mut outbound {
        state(&mut result.call, &mut result.effects, effect, now_ms);
    }
    result.effects.outbound = outbound;
    disarm_ended(&mut result.call, &mut result.effects);
    result
}

fn state(call: &mut Call, fx: &mut HandlerEffects, effect: &mut OutboundSipEffect, now_ms: i64) {
    let Some(leg_id) = effect.leg_id.as_deref().filter(|_| !effect.is_hop_ack()) else { return };
    match &mut effect.body {
        OutboundBody::Request(req) if *req.method() != Method::Cancel => {
            let timer = find_leg(call, leg_id).and_then(|leg| leg.session_timer.as_deref());
            let Some(stated) = stated_request(timer, req) else { return };
            restate_retained(call, req.image(), stated.image());
            *req = stated;
        }
        OutboundBody::Response(resp) => {
            let authored = effect.provenance == Provenance::Authored;
            if resp.status() == 422 && authored {
                return;
            }
            let settled = answer(call, fx, leg_id, resp, now_ms);
            let runs = find_leg(call, leg_id).is_some_and(|leg| leg.session_timer.is_some());
            let Some(stated) = stated_response(call, leg_id, runs, settled, resp) else { return };
            restate_retained(call, resp.image(), stated.image());
            *resp = stated;
        }
        OutboundBody::Request(_) | OutboundBody::Datagram(_) => {}
    }
}

/// `req` as a leg holding `timer` sends it; `None` where it already reads so.
fn stated_request(timer: Option<&LegSessionTimer>, req: &SipRequest) -> Option<SipRequest> {
    let mut lines = withdrawn(req.headers());
    match timer {
        None => apply_withheld_option_tags(&mut lines, &[TIMER.to_string()]),
        Some(_) if *req.method() == Method::Ack => {}
        Some(timer) => {
            generators::offer_session_timer(&mut lines);
            let asks = match req.method() {
                Method::Invite => true,
                Method::Update => timer.running.is_some(),
                _ => false,
            };
            if asks {
                generators::state_session_timer(&mut lines, machine::asked_lines(timer));
            }
        }
    }
    if lines == req.headers() {
        return None;
    }
    let draft = NAMES.iter().fold(req.thaw(), |d, name| d.remove(name));
    timer_lines(&lines).fold(draft, |d, (name, value)| d.push_raw(name, value)).freeze().ok()
}

/// What a 2xx to an INVITE or UPDATE states of the session it settles.
struct Settled {
    lines: SessionTimerLines,
    /// Whether the request's sender takes part, so the 2xx requires it to.
    requires: bool,
}

/// The session the response `resp` settles on `leg_id`, running from `now_ms`.
/// A final takes what its request asked; a 2xx to a request that left nothing
/// to take restates the session that runs, and extends nothing.
fn answer(
    call: &mut Call,
    fx: &mut HandlerEffects,
    leg_id: &str,
    resp: &SipResponse,
    now_ms: i64,
) -> Option<Settled> {
    let method = resp.cseq().method();
    if resp.status() < 200 || !matches!(method, Method::Invite | Method::Update) {
        return None;
    }
    let mut taken = None;
    let cseq = i64::from(resp.cseq().seq());
    update_leg(call, leg_id, |leg| {
        taken = leg.session_timer.as_deref_mut().and_then(|timer| timer.take_asked(cseq));
    });
    let timer = find_leg(call, leg_id)?.session_timer.as_deref()?;
    if resp.status() >= 300 {
        return None;
    }
    let running = match (timer.running, *method == Method::Invite) {
        (None, false) => return None,
        (Some(running), _) if taken.is_none() => running,
        _ => {
            let running = machine::answers(timer, taken.as_ref());
            settle(call, fx, leg_id, running, now_ms);
            running
        }
    };
    let requires = taken.is_some_and(|asked| asked.takes_part);
    Some(Settled { lines: machine::answered_lines(running), requires })
}

/// `resp` as it is sent on `leg_id`, which holds a timer where `runs`, stating
/// what it settled; `None` where it already reads so.
fn stated_response(
    call: &mut Call,
    leg_id: &str,
    runs: bool,
    settled: Option<Settled>,
    resp: &SipResponse,
) -> Option<SipResponse> {
    let mut lines = withdrawn(resp.headers());
    if !runs {
        apply_withheld_option_tags(&mut lines, &[TIMER.to_string()]);
    }
    if let Some(Settled { lines: stated, requires }) = settled {
        generators::state_session_timer(&mut lines, stated);
        if requires {
            generators::require_session_timer(&mut lines);
        }
    }
    let refused = resp.status() == 422;
    if lines == resp.headers() && !refused {
        return None;
    }
    let mut draft = NAMES.iter().fold(resp.thaw(), |d, name| d.remove(name));
    draft = timer_lines(&lines).fold(draft, |d, (name, value)| d.push_raw(name, value));
    if refused {
        draft = draft.with_status(500, "Server Internal Error");
        if answers_initial(call, leg_id, resp) {
            *call.a_leg.invite_final_sent_mut() = Some(500);
        } else {
            draft = draft
                .remove(&HeaderName::RetryAfter)
                .push_raw(HeaderName::RetryAfter, RETRY_AFTER_422.to_string());
        }
    }
    draft.freeze().ok()
}

/// Whether `resp`, sent on `leg_id`, answers the caller's initial INVITE.
fn answers_initial(call: &Call, leg_id: &str, resp: &SipResponse) -> bool {
    leg_id == call.a_leg.leg_id
        && *resp.cseq().method() == Method::Invite
        && resp.cseq().seq() == call.a_leg_invite.cseq
}

/// The headers that negotiate the timer.
const NAMES: [HeaderName; 4] =
    [HeaderName::Supported, HeaderName::Require, HeaderName::SessionExpires, HeaderName::MinSe];

/// The lines of `lines` that negotiate the timer.
fn timer_lines(lines: &[SipHeader]) -> impl Iterator<Item = (HeaderName, String)> + '_ {
    lines.iter().filter_map(|line| {
        let name = NAMES.into_iter().find(|name| name.matches(line.name.as_str()))?;
        Some((name, line.value.to_string()))
    })
}

#[cfg(test)]
#[path = "send_tests.rs"]
mod tests;
