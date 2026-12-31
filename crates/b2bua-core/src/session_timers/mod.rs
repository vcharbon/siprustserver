//! The session timers the stack runs on its own account, hop by hop (RFC 4028,
//! ADR-0094): a leg takes the timer its side of the route states
//! ([`latch_caller`], [`latch_dialled`]), the messages of the call negotiate it
//! ([`receive`], [`send`]), the rules `session-refresh*` refresh it where it is
//! this stack's to refresh, and its expiry ends the call.
//!
//! A call that runs none ([`runs_own`]) passes through here unread: the parties'
//! own timer is relayed. On one that does, no session-timer line of one leg
//! reaches another, and a leg that holds no timer negotiates none.

mod machine;
pub(crate) mod receive;
pub(crate) mod send;

use call::features::FeatureActivations;
use call::helpers::{disarm_timer, find_leg, leg_is_going_away, retire_timers, update_leg};
use call::{
    AskedSessionTimer, Call, Leg, LegKind, LegSessionTimer, RefreshedBy, RunningSessionTimer,
    TimerKey, TimerType,
};
use sip_message::generators::{self, Refresher};
use sip_message::header::{Allow, Unsupported};
use sip_message::{SipHeader, SipRequest, SipResponse};

use crate::effects::{CriticalStateEffect, HandlerEffects};
use crate::rules::relay::TIMER;
use crate::rules::stated_headers::answering_leg;
use crate::timer_arm::arm;

/// How long after a refresh that did not refresh the session the next is due,
/// and after one that could not leave.
pub const REFRESH_STEP_MS: i64 = 10_000;

/// The refusals of its refreshes after which this stack sends no other: the
/// session's expiry decides.
pub const REFUSALS_RETRIED: u8 = 3;

/// Whether `status` says that a party serves no `method` where it is UPDATE.
pub fn update_unserved(method: &str, status: u16) -> bool {
    method == "UPDATE" && matches!(status, 405 | 501)
}

/// Whether the stack runs a session timer of its own on `call`: a leg holds
/// one, or the route in force states one for a side.
pub fn runs_own(call: &Call) -> bool {
    legs(call).any(|leg| leg.session_timer.is_some()) || states_one(call.features.as_deref())
}

/// Whether `features` state a timer for a side that would take it: the tag the
/// decision withholds concerns the legs the call dials.
fn states_one(features: Option<&FeatureActivations>) -> bool {
    let caller = features.and_then(|f| f.session_timers).and_then(|t| t.caller);
    caller.is_some() || for_dialled(features, None).is_some()
}

/// The timer a leg of `kind` dialled under `features` takes. A media leg takes
/// none, nor does any where the decision withholds `timer`; a tag an 18x
/// strategy withholds is the parties' own, and does not reach here.
fn for_dialled(
    features: Option<&FeatureActivations>,
    kind: Option<LegKind>,
) -> Option<LegSessionTimer> {
    let features = features?;
    let withheld = features.withhold_option_tags.iter().flatten();
    if kind == Some(LegKind::Media) || names_timer(withheld) {
        return None;
    }
    features.session_timers?.callee.map(LegSessionTimer::new)
}

fn names_timer<'a>(mut tags: impl Iterator<Item = &'a String>) -> bool {
    tags.any(|tag| tag.eq_ignore_ascii_case(TIMER))
}

fn legs(call: &Call) -> impl Iterator<Item = &Leg> {
    std::iter::once(&call.a_leg).chain(call.b_legs.iter())
}

/// The caller's leg takes the timer the route in force states for her side, in
/// place of one an earlier, refused route gave it, and notes what her INVITE
/// `a_invite` asks. Hands back the floor owed her in a 422 where it asks an
/// interval under it.
pub fn latch_caller(call: &mut Call, a_invite: &SipRequest) -> Option<u32> {
    let stated = call.features.as_ref().and_then(|f| f.session_timers).and_then(|t| t.caller);
    call.a_leg.session_timer = stated.map(|timer| Box::new(LegSessionTimer::new(timer)));
    let timer = call.a_leg.session_timer.as_deref_mut()?;
    note_request(timer, a_invite);
    interval_refused(timer, a_invite)
}

/// `leg`, of `kind`, about to join `call`, takes the timer the route in force
/// states for the side it faces.
pub fn latch_dialled(call: &Call, leg: &mut Leg, kind: Option<LegKind>) {
    leg.session_timer = for_dialled(call.features.as_deref(), kind).map(Box::new);
}

/// The floor a 422 owes `req`, an INVITE or UPDATE on a leg holding `timer`
/// (RFC 4028 §8.1): its own `Min-SE` or the side's, the larger.
pub fn interval_refused(timer: &LegSessionTimer, req: &SipRequest) -> Option<u32> {
    generators::interval_under(req.headers(), timer.wanted.min_se())
}

/// Whether `resp`, from `leg`'s party and not yet noted on it, is a 422 whose
/// floor a request sent after it asks and the refused one did not.
pub(crate) fn asks_more(leg: &Leg, resp: &SipResponse) -> bool {
    let floor = (resp.status() == 422).then(|| generators::min_se(resp.headers())).flatten();
    leg.session_timer
        .as_deref()
        .zip(floor)
        .is_some_and(|(timer, floor)| machine::raises(timer, floor))
}

/// Keep what `req`, an INVITE or UPDATE of the party's, asks and states of it
/// ([`note_party`]).
fn note_request(timer: &mut LegSessionTimer, req: &SipRequest) {
    let headers = req.headers();
    timer.note_asked(AskedSessionTimer {
        cseq: i64::from(req.cseq().seq()),
        takes_part: generators::names_session_timer(headers),
        interval_sec: generators::session_interval(headers),
        min_se_sec: generators::min_se(headers),
        refresher: generators::session_refresher(headers).map(|named| match named {
            Refresher::Uac => RefreshedBy::Peer,
            Refresher::Uas => RefreshedBy::Us,
        }),
    });
    note_party(timer, req);
}

/// Keep what `req` states of the party whatever it asks: its floor, and the
/// methods it takes.
fn note_party(timer: &mut LegSessionTimer, req: &SipRequest) {
    let floor = generators::min_se(req.headers()).unwrap_or(0);
    timer.min_se_seen = timer.min_se_seen.max(floor);
    note_allow(timer, req.token_set::<Allow>().and_then(Result::ok));
}

/// Keep whether the party takes an UPDATE, as the `Allow` of its message says;
/// a message without one says nothing.
fn note_allow(timer: &mut LegSessionTimer, allow: Option<Allow>) {
    if let Some(allow) = allow {
        timer.peer_takes_update = allow.contains("UPDATE");
    }
}

/// The session timer a request of `leg_id` requires and this stack's own 2xx
/// cannot accept, for the 420 it draws instead (RFC 3261 §8.2.2.3): none on a
/// leg that runs one.
pub fn unserved_by_own_2xx(call: &Call, leg_id: &str, req: &SipRequest) -> Option<Unsupported> {
    let runs = find_leg(call, leg_id).is_some_and(|leg| leg.session_timer.is_some());
    (!runs).then(|| sip_message::option_tags::required_end_to_end(req)).flatten()
}

/// Settle the timer on `copy`, the headers `req` is relayed with, where `call`
/// runs one of its own: it states none, but the requirement of a sender whose
/// leg runs one. A requirement the copy lost is one nobody serves
/// ([`sip_message::option_tags::dropped_on_relay`]), which `req` is refused
/// for; the one kept is met here, and leaves the copy as the turn lands
/// ([`send`]).
pub(crate) fn keep_served(call: &Call, req: &SipRequest, copy: &mut Vec<SipHeader>) {
    if !runs_own(call) {
        return;
    }
    generators::withdraw_session_timer(copy);
    let runs = answering_leg(call, req)
        .and_then(|leg_id| find_leg(call, leg_id))
        .is_some_and(|leg| leg.session_timer.is_some());
    if runs && sip_message::option_tags::required_end_to_end(req).is_some() {
        generators::require_session_timer(copy);
    }
}

/// The option tags the caller's INVITE `a_invite` requires that `call` cannot
/// serve, `withheld` being those its route keeps from the destination, on a
/// call that runs a session timer of its own; the outer `None` on any other.
pub fn unserved_of_caller(
    call: &Call,
    a_invite: &SipRequest,
    mut withheld: Vec<String>,
) -> Option<Option<Unsupported>> {
    if !runs_own(call) {
        return None;
    }
    withheld.retain(|tag| !tag.eq_ignore_ascii_case(TIMER));
    if call.a_leg.session_timer.is_none() {
        withheld.push(TIMER.to_string());
    }
    Some(sip_message::option_tags::unserved(a_invite, &withheld))
}

/// A 2xx settled `running` on `leg_id` at `now_ms`: the session runs from now,
/// its two deadlines on the ledger, the refresh only where it is this stack's.
/// A leg going away arms none.
fn settle(
    call: &mut Call,
    fx: &mut HandlerEffects,
    leg_id: &str,
    running: RunningSessionTimer,
    now_ms: i64,
) {
    update_leg(call, leg_id, |leg| {
        if let Some(timer) = leg.session_timer.as_deref_mut() {
            timer.running = Some(running);
            timer.refused = 0;
        }
    });
    if find_leg(call, leg_id).is_none_or(|leg| leg_is_going_away(call.state, leg)) {
        return;
    }
    let interval = running.interval_sec;
    let expiry = now_ms.saturating_add(machine::expiry_delay_ms(interval));
    arm(call, fx, TimerKey::leg(TimerType::SessionExpiry, leg_id), expiry);
    let refresh = TimerKey::leg(TimerType::SessionRefresh, leg_id);
    match running.refresher {
        RefreshedBy::Us => {
            let at = now_ms.saturating_add(machine::refresh_delay_ms(interval));
            arm(call, fx, refresh, at);
        }
        RefreshedBy::Peer => {
            if let Some(entry) = disarm_timer(call, &refresh) {
                fx.critical.push(CriticalStateEffect::CancelTimer { key: entry.key });
            }
        }
    }
}

/// Take the deadlines of every leg going away off the ledger.
fn disarm_ended(call: &mut Call, fx: &mut HandlerEffects) {
    let standing: Vec<String> = legs(call)
        .filter(|leg| !leg_is_going_away(call.state, leg))
        .map(|leg| leg.leg_id.clone())
        .collect();
    let ended = retire_timers(call, |t| {
        matches!(t.timer_type(), TimerType::SessionRefresh | TimerType::SessionExpiry)
            && !t.leg_id().is_some_and(|leg| standing.iter().any(|s| s == leg))
    });
    fx.critical.extend(ended.into_iter().map(|t| CriticalStateEffect::CancelTimer { key: t.key }));
}

/// `headers` without any session-timer negotiation, their `Supported` left.
fn withdrawn(headers: &[SipHeader]) -> Vec<SipHeader> {
    let mut lines = headers.to_vec();
    generators::withdraw_session_timer(&mut lines);
    lines
}
