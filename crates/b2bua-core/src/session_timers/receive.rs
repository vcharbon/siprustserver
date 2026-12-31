//! What a party's messages say of its leg's session timer (ADR-0094), read
//! before the rules read them.

use call::helpers::{find_leg, update_leg, Resolved};
use call::{Call, Leg, LegSessionTimer, TimerKey, TimerType};
use sip_message::generators;
use sip_message::header::Allow;
use sip_message::{Method, SipRequest, SipResponse};

use super::{machine, note_allow, note_party, note_request, settle, update_unserved};
use crate::effects::HandlerEffects;
use crate::rules::actions::target_refresh::answers_sent_refresh;

/// Note what `req`, received on `leg_id`, states: an INVITE or an UPDATE on a
/// leg that runs a timer. An UPDATE of the early dialog asks nothing (RFC 4028
/// §7.4), so none takes the place of the ask of the INVITE still open.
pub(crate) fn asked(call: &mut Call, leg_id: &str, req: &SipRequest) {
    match req.method() {
        Method::Invite => update_timer(call, leg_id, |timer| note_request(timer, req)),
        Method::Update => update_timer(call, leg_id, |timer| match timer.running {
            Some(_) => note_request(timer, req),
            None => note_party(timer, req),
        }),
        _ => {}
    }
}

/// Read `resp`, the first copy of a response received on `leg_id`: the floor
/// of a 422, the `Allow` of any, the refusal of a refresh ([`refused`]), and the
/// session a 2xx starts or refreshes ([`starts_session`]) from `now_ms`.
pub(crate) fn answered(
    call: &mut Call,
    fx: &mut HandlerEffects,
    leg_id: &str,
    resp: &SipResponse,
    resolved: &Resolved,
    now_ms: i64,
) {
    let floor = match (resp.status(), resp.cseq().method()) {
        (422, Method::Invite | Method::Update) => generators::min_se(resp.headers()).unwrap_or(0),
        _ => 0,
    };
    update_timer(call, leg_id, |timer| {
        timer.min_se_seen = timer.min_se_seen.max(floor);
        note_allow(timer, resp.token_set::<Allow>().and_then(Result::ok));
    });
    if !(200..300).contains(&resp.status()) {
        return refused(call, leg_id, resp, resolved);
    }
    let Some(leg) = find_leg(call, leg_id) else { return };
    let Some(timer) = leg.session_timer.as_deref() else { return };
    if !starts_session(call, leg, timer, resp, resolved) {
        return;
    }
    let headers = resp.headers();
    let stated = generators::session_interval(headers);
    let running = machine::takes(timer, stated, generators::session_refresher(headers));
    settle(call, fx, leg_id, running, now_ms);
}

/// Read `resp`, a response other than a 2xx on `leg_id`, as the refusal of this
/// stack's refresh where it is one: an UPDATE the party does not serve is not
/// asked of it again, and any other refusal is counted, unless the session was
/// refreshed while the refresh was out.
fn refused(call: &mut Call, leg_id: &str, resp: &SipResponse, resolved: &Resolved) {
    let answered = resolved.record.as_deref().filter(|(_, r)| r.is_session_refresh());
    let (Some((_, record)), true) = (answered, resp.status() >= 300) else { return };
    let since = armed(call, &TimerKey::leg(TimerType::SessionRefresh, leg_id));
    let unserved = update_unserved(&record.method, resp.status());
    update_timer(call, leg_id, |timer| {
        if unserved {
            timer.peer_takes_update = false;
        } else if !since {
            timer.refused = timer.refused.saturating_add(1);
        }
    });
}

fn armed(call: &Call, key: &TimerKey) -> bool {
    call.timers.iter().any(|t| &t.key == key)
}

/// Whether the 2xx `resp` starts `leg`'s session or refreshes the one that
/// runs: the first to the INVITE that dialled the leg, or one to a re-INVITE or
/// UPDATE of this stack's in a session that runs. An UPDATE of the early dialog
/// starts none (RFC 4028 §7.4).
fn starts_session(
    call: &Call,
    leg: &Leg,
    timer: &LegSessionTimer,
    resp: &SipResponse,
    resolved: &Resolved,
) -> bool {
    if timer.running.is_none() {
        return *resp.cseq().method() == Method::Invite
            && leg.dialled_cseq() == Some(i64::from(resp.cseq().seq()));
    }
    resolved
        .dialog
        .as_ref()
        .is_some_and(|id| answers_sent_refresh(call, &leg.leg_id, id, resp, resolved))
}

fn update_timer(call: &mut Call, leg_id: &str, f: impl FnOnce(&mut LegSessionTimer)) {
    update_leg(call, leg_id, |leg| {
        if let Some(timer) = leg.session_timer.as_deref_mut() {
            f(timer);
        }
    });
}
