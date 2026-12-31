//! A call whose decision states a session timer per side, and what the stack
//! runs on each of its legs.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut, B2buaSutBuilder};
use call::features::{SessionTimer, SessionTimers};
use call::{RefreshedBy, TerminationCause, TimerType};
use scenario_harness::agent::Invite;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::{SipRequest, SipResponse};

/// Longer than any call here: no probe crosses the timers under test, and no
/// call is long enough to be read as silent.
const KEEPALIVE: Duration = Duration::from_secs(3600);

/// Past a request's hops through the stack and short of its first
/// retransmission (RFC 3261 §17.1.2.2, T1).
pub(super) const RELAY_WINDOW: Duration = Duration::from_millis(300);

const CALL_ID: &str = "own-timer@127.0.0.1";
const FROM_TAG: &str = "own-timer-caller";

pub(super) type Lines<'a> = &'a [(&'a str, &'a str)];

/// A caller's INVITE stating she takes the refresher's role at 600 seconds.
pub(super) const SHE_REFRESHES: Lines =
    &[("Supported", "timer"), ("Session-Expires", "600;refresher=uac")];
/// A callee's 2xx taking the refresher's role at 600 seconds.
pub(super) const HE_REFRESHES: Lines =
    &[("Require", "timer"), ("Session-Expires", "600;refresher=uas")];

/// The timer of a side asked `interval_sec`, accepting no less than 90.
pub(super) fn every(interval_sec: u32) -> Option<SessionTimer> {
    Some(SessionTimer { interval_sec, min_se_sec: 90 })
}

/// A stack whose decision routes every call to bob under `caller` and
/// `callee`, the route then changed by `also`.
pub(super) fn routed(
    bob_port: u16,
    (caller, callee): (Option<SessionTimer>, Option<SessionTimer>),
    also: fn(&mut RouteDecision),
) -> B2buaSutBuilder {
    let decide = move |_: &_| {
        let mut route = route_to("127.0.0.1", bob_port);
        route.features.session_timers = Some(SessionTimers { caller, callee });
        also(&mut route);
        NewCallResponse::Route(route)
    };
    B2buaSut::builder(Arc::new(ScriptedDecisionEngine::builder().fallback(decide).build()))
        .tune(|c| c.keepalive_interval_sec = KEEPALIVE.as_secs().cast_signed())
}

/// The scene of a stack [`routed`] so, its route left as stated.
pub(super) async fn scene(
    name: &str,
    caller: Option<SessionTimer>,
    callee: Option<SessionTimer>,
) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob| routed(bob, (caller, callee), |_| {})).await
}

/// alice's INVITE to bob stating `lines`, with an offer.
pub(super) fn invite<'a>(s: &'a B2buaScene, lines: Lines<'_>) -> Invite<'a> {
    let invite = s.alice.invite(&s.bob).identity(CALL_ID, FROM_TAG).with_sdp(OFFER_SDP);
    lines.iter().fold(invite, |i, (name, value)| i.with_header(name, value)).through(s.b2bua.addr)
}

/// A confirmed call: the INVITE bob read, the 2xx alice read, their dialogs.
pub(super) struct Up {
    pub(super) at_bob: SipRequest,
    pub(super) at_alice: SipResponse,
    pub(super) alice: Dialog,
    pub(super) bob: Dialog,
}

/// alice's call stating `asked`, answered by bob's 2xx stating `answered`.
pub(super) async fn up(s: &B2buaScene, asked: Lines<'_>, answered: Lines<'_>) -> Up {
    let mut call = invite(s, asked).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let at_bob = uas.request().clone();
    let ok = uas.respond(200, "OK").with_sdp(ANSWER_SDP);
    answered.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
    let at_alice = call.expect(200).await;
    let alice = call.ack().await;
    s.bob.receive("ACK").await;
    Up { at_bob, at_alice, alice, bob: uas.dialog() }
}

/// `from`'s re-INVITE restating her session and `asked`, answered by `to`'s
/// 2xx stating `answered`: the request `to` read and the 2xx she read.
pub(super) async fn reinvite(
    from: &mut Dialog,
    to: &Agent,
    asked: Lines<'_>,
    answered: Lines<'_>,
) -> (SipRequest, SipResponse) {
    let request = from.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP);
    let request = asked.iter().fold(request, |r, (name, value)| r.with_header(name, value));
    let mut refresh = request.send().await;
    let mut taken = to.receive("INVITE").await;
    let read = taken.request().clone();
    let ok = taken.respond(200, "OK").with_sdp(ANSWER_SDP);
    answered.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
    let settled = refresh.expect(200).await;
    from.ack(None).await;
    to.receive("ACK").await;
    (read, settled)
}

/// The lines of `name` a request states.
pub(super) fn asks(req: &SipRequest, name: HeaderName) -> Vec<&str> {
    req.raw(name).collect()
}

/// The lines of `name` a response states.
pub(super) fn states(resp: &SipResponse, name: HeaderName) -> Vec<&str> {
    resp.raw(name).collect()
}

/// Whether a request offers the timer in `Supported`.
pub(super) fn offers(req: &SipRequest) -> bool {
    sip_message::generators::offers_session_timer(req.headers())
}

/// The call as it stands.
pub(super) fn standing(s: &B2buaScene) -> call::Call {
    let call_ref = call::derive_call_ref("w0", CALL_ID, FROM_TAG);
    s.b2bua.live_call(&call_ref).expect("the call is live")
}

/// The interval that runs on `leg_id`, and who refreshes it.
pub(super) fn runs(s: &B2buaScene, leg_id: &str) -> Option<(u32, RefreshedBy)> {
    let call = standing(s);
    let leg = call::helpers::find_leg(&call, leg_id).expect("the leg");
    let running = leg.session_timer.as_ref()?.running?;
    Some((running.interval_sec, running.refresher))
}

/// In how many seconds the timer `timer_type` of `leg_id` fires.
pub(super) fn due_in(s: &B2buaScene, leg_id: &str, timer_type: &TimerType) -> Option<i64> {
    let call = standing(s);
    let armed =
        call.timers.iter().find(|t| t.leg_id() == Some(leg_id) && t.timer_type() == timer_type)?;
    let left_ms = armed.fire_at - s.b2bua.clock().now_ms();
    Some((left_ms + 500).div_euclid(1000))
}

/// How a call whose parties both take a BYE now ended: its one CDR's cause.
pub(super) async fn hung_up_on(s: &B2buaScene) -> TerminationCause {
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    s.b2bua.cdr_records()[0].termination.as_ref().expect("a termination record").cause
}

/// bob's session at 600 seconds, its refresh the stack's, and alice's leg
/// without a timer.
pub(super) async fn we_refresh_bob(name: &str) -> (B2buaScene, Up) {
    let s = scene(name, None, every(600)).await;
    let call = up(&s, &[], &[("Require", "timer"), ("Session-Expires", "600;refresher=uac")]).await;
    (s, call)
}
