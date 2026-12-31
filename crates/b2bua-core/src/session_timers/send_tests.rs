use super::*;
use crate::effects::{CriticalStateEffect, OutboundTxnMode};
use crate::test_call::{invite, src};
use call::features::{FeatureActivations, SessionTimer, SessionTimers};
use call::{AskedSessionTimer, CallModelState, RefreshedBy, TimerType};
use proptest::prelude::*;
use sip_message::generators::{generate_response, GenerateResponseOpts};

const OURS: SessionTimer = SessionTimer { interval_sec: 600, min_se_sec: 90 };

/// A call whose caller's side runs [`OURS`], her INVITE's ask taken in, and a
/// response of `status` to that INVITE stating `lines`, sent as `provenance`.
fn answering(
    status: u16,
    lines: &[(&str, &str)],
    provenance: Provenance,
) -> (Call, OutboundSipEffect) {
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let request = invite("own-timer");
    let mut call = crate::initial_invite::build_initial_call(&request, src(), &config, &mut ids, 0);
    call.features = Some(Box::new(FeatureActivations {
        session_timers: Some(SessionTimers { caller: Some(OURS), callee: None }),
        ..crate::decision::default_platform_features()
    }));
    assert_eq!(super::super::latch_caller(&mut call, &request), None);
    let extra_headers = lines
        .iter()
        .map(|(n, v)| SipHeader { name: n.to_string().into(), value: v.to_string().into() })
        .collect();
    let opts =
        GenerateResponseOpts { to_tag: Some("own".into()), extra_headers, ..Default::default() };
    let resp = generate_response(&request, status, "Fixture", &opts).expect("a fixed response");
    let effect = OutboundSipEffect {
        body: OutboundBody::Response(resp),
        mode: OutboundTxnMode::ServerResponse,
        destination: ("192.0.2.9".into(), 5060),
        label: "fixture".into(),
        leg_id: Some("a".into()),
        provenance,
        from_leg: None,
    };
    (call, effect)
}

fn sent(call: Call, effect: OutboundSipEffect, now_ms: i64) -> (HandlerResult, SipResponse) {
    let mut effects = HandlerEffects::new();
    effects.outbound.push(effect);
    let result = state_own(HandlerResult { call, effects }, now_ms);
    let OutboundBody::Response(resp) = &result.effects.outbound[0].body else {
        panic!("the response leaves as one");
    };
    let resp = resp.clone();
    (result, resp)
}

fn lines(resp: &SipResponse, name: HeaderName) -> Vec<&str> {
    resp.raw(name).collect()
}

fn armed(call: &Call) -> Vec<(&TimerType, i64)> {
    call.timers.iter().map(|t| (t.timer_type(), t.fire_at)).collect()
}

/// A callee's 422 to the caller's own INVITE refuses an interval she never
/// asked: 500, and no `Retry-After` for a call that is over.
#[test]
fn a_relayed_422_to_the_initial_invite_leaves_as_500() {
    let (mut call, effect) = answering(422, &[("Min-SE", "1200")], Provenance::Relayed);
    *call.a_leg.invite_final_sent_mut() = Some(422);
    let (result, resp) = sent(call, effect, 0);
    assert_eq!(resp.status(), 500);
    assert!(lines(&resp, HeaderName::MinSe).is_empty());
    assert!(lines(&resp, HeaderName::RetryAfter).is_empty());
    assert_eq!(result.call.a_leg.invite_final_sent(), Some(500), "the record says what left");
    assert!(armed(&result.call).is_empty());
}

/// The stack's own 422 states the floor it refuses under.
#[test]
fn an_authored_422_keeps_its_floor() {
    let (call, effect) = answering(422, &[("Min-SE", "300")], Provenance::Authored);
    let (_, resp) = sent(call, effect, 0);
    assert_eq!(resp.status(), 422);
    assert_eq!(lines(&resp, HeaderName::MinSe), ["300"]);
}

/// An UPDATE of the early dialog leaves the INVITE's ask where it is, however
/// many come, and still states the party's floor.
#[test]
fn early_updates_do_not_displace_the_invites_ask() {
    let (mut call, _) = answering(200, &[], Provenance::Relayed);
    let ask = call.a_leg.session_timer.as_ref().map(|t| t.asked.clone());
    for cseq in 2..6 {
        let update = invite("own-timer")
            .thaw()
            .with_method(Method::Update)
            .remove(&HeaderName::CSeq)
            .push_raw(HeaderName::CSeq, format!("{cseq} UPDATE"))
            .push_raw(HeaderName::MinSe, format!("{cseq}00"));
        let update = update.freeze().expect("a fixed request");
        super::super::receive::asked(&mut call, "a", &update);
    }
    let timer = call.a_leg.session_timer.as_ref().expect("her side's timer");
    assert_eq!(Some(timer.asked.clone()), ask);
    assert_eq!(timer.min_se_seen, 500);
}

proptest! {
    /// Whatever her requests ask in turn, and however each is answered, a
    /// session that runs holds one expiry and, where the refresh is this
    /// stack's, one refresh before it.
    #[test]
    fn a_running_session_always_holds_its_deadlines(
        asks in proptest::collection::vec(
            (any::<Option<u32>>(), any::<Option<u32>>(), any::<bool>(), 0..3u8, any::<bool>()),
            1..12,
        ),
    ) {
        let (mut call, ok) = answering(200, &[], Provenance::Relayed);
        let (_, refused) = answering(488, &[], Provenance::Relayed);
        let roles = [None, Some(RefreshedBy::Us), Some(RefreshedBy::Peer)];
        for (at, (interval_sec, min_se_sec, takes_part, role, accepted)) in (0i64..).zip(asks) {
            let refresher = roles[usize::from(role)];
            let asked =
                AskedSessionTimer { cseq: 1, takes_part, interval_sec, min_se_sec, refresher };
            let timer = call.a_leg.session_timer.as_deref_mut().expect("her side's timer");
            timer.note_asked(asked);
            let effect = if accepted { ok.clone() } else { refused.clone() };
            call = sent(call, effect, at * 10_000).0.call;
            let timer = call.a_leg.session_timer.as_deref().expect("her side's timer");
            prop_assert!(timer.asked.is_empty(), "a final takes the ask");
            let armed = armed(&call);
            let due = |t: &TimerType| {
                let of: Vec<i64> = armed.iter().filter(|(k, _)| *k == t).map(|(_, at)| *at).collect();
                of
            };
            let (expiry, refresh) =
                (due(&TimerType::SessionExpiry), due(&TimerType::SessionRefresh));
            let Some(running) = timer.running else {
                prop_assert!(armed.is_empty());
                continue;
            };
            prop_assert_eq!(expiry.len(), 1);
            let ours = running.refresher == RefreshedBy::Us;
            prop_assert_eq!(refresh.len(), usize::from(ours));
            prop_assert!(refresh.iter().all(|at| *at < expiry[0]));
        }
    }
}

/// A 2xx sent again restates the session that runs and moves no deadline.
#[test]
fn a_2xx_that_takes_no_ask_extends_nothing() {
    let theirs = [("Session-Expires", "1800;refresher=uac"), ("Require", "timer")];
    let (call, effect) = answering(200, &theirs, Provenance::Relayed);
    let (first, resp) = sent(call, effect.clone(), 1_000);
    assert_eq!(lines(&resp, HeaderName::SessionExpires), ["600;refresher=uas"]);
    assert!(lines(&resp, HeaderName::Require).is_empty(), "she named no timer");
    let deadlines = [(&TimerType::SessionExpiry, 569_000), (&TimerType::SessionRefresh, 301_000)];
    assert_eq!(armed(&first.call), deadlines);
    let running = first.call.a_leg.session_timer.as_ref().and_then(|t| t.running);
    assert_eq!(running.map(|r| r.refresher), Some(RefreshedBy::Us));

    let (again, resp) = sent(first.call, effect, 9_000);
    assert_eq!(lines(&resp, HeaderName::SessionExpires), ["600;refresher=uas"]);
    assert_eq!(armed(&again.call), deadlines);
}

/// A call going away holds no deadline of a session, one armed before included.
#[test]
fn a_call_going_away_arms_none_and_drops_the_ones_it_holds() {
    let (call, effect) = answering(200, &[], Provenance::Relayed);
    let (first, _) = sent(call, effect.clone(), 0);
    let mut call = first.call;
    assert_eq!(call.timers.len(), 2);
    call.state = CallModelState::Terminating;
    let (ended, _) = sent(call, effect, 0);
    assert!(armed(&ended.call).is_empty());
    let cancelled = ended.effects.critical.iter();
    let cancelled = cancelled.filter(|e| matches!(e, CriticalStateEffect::CancelTimer { .. }));
    assert_eq!(cancelled.count(), 2);
}
