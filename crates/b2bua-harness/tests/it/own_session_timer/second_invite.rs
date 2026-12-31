//! The INVITE that dials a leg, refused 422 for its session interval, leaves
//! once more on that leg at the floor the 422 states (RFC 4028 §7.3,
//! ADR-0094).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::{ChargingVectorFeature, SessionTimers, StatedHeaders};
use call::header_update::HeaderUpdate;
use call::{CdrEventType, RefreshedBy, TimerType};
use scenario_harness::callflow::ANSWER_SDP;
use scenario_harness::{ClientInvite, ServerTxn};
use sip_message::header::HeaderName;
use sip_message::SipRequest;

use super::timed::{asks, due_in, every, invite, runs, standing};

pub(super) const TOO_SMALL: &str = "Session Interval Too Small";
const WITHOUT_UPDATE: (&str, &str) = ("Allow", "INVITE, ACK, CANCEL, BYE");

/// A stack that asks bob 600 seconds beside a header and a charging vector of
/// its own, and carol after him, counting the failures the decision is asked
/// about.
pub(super) async fn dialling(name: &str, carol_port: u16) -> (B2buaScene, Arc<AtomicUsize>) {
    let consulted = Arc::new(AtomicUsize::new(0));
    let consults = consulted.clone();
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        let route = move |port: u16| {
            let mut route = route_to("127.0.0.1", port);
            let mut stated = StatedHeaders::default();
            stated
                .every_message
                .insert("X-Route".into(), HeaderUpdate::Set(vec!["gold".into(), "west".into()]));
            route.features.stated_headers = Some(stated);
            route.features.charging_vector = Some(ChargingVectorFeature::default());
            route.features.session_timers =
                Some(SessionTimers { caller: None, callee: every(600) });
            route
        };
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut first = route(bob_port);
                first.callback_context = Some("second-invite".into());
                NewCallResponse::Route(first)
            })
            .on_failure(move |_| {
                consults.fetch_add(1, Ordering::Relaxed);
                CallTreatment::Route(route(carol_port))
            })
            .build();
        B2buaSut::builder(Arc::new(engine)).tune(|c| c.keepalive_interval_sec = 3600)
    })
    .await;
    (s, consulted)
}

/// alice's call to bob, his 422 stating `min_se` ACKed: her INVITE, and the
/// one he refused.
pub(super) async fn refused_at(s: &B2buaScene, min_se: &str) -> (ClientInvite, ServerTxn) {
    let call = invite(s, &[]).send().await;
    let mut first = s.bob.receive("INVITE").await;
    first.respond(422, TOO_SMALL).with_header("Min-SE", min_se).await;
    s.bob.receive("ACK").await;
    (call, first)
}

/// The lines of `req` a second dialling leaves as they are, by name: the order
/// of two headers says nothing (RFC 3261 §7.3.1), that of one's lines does.
fn kept(req: &SipRequest) -> Vec<(String, String)> {
    let changed =
        [HeaderName::Via, HeaderName::CSeq, HeaderName::SessionExpires, HeaderName::MinSe];
    let mut lines: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter(|line| !changed.iter().any(|name| name.matches(line.name.as_str())))
        .map(|line| (line.name.to_string(), line.value.to_string()))
        .collect();
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    lines
}

/// bob's 422 asks 1200: he is sent the same INVITE under the next CSeq and a new
/// branch, asking that, and his 200 to it sets the call up, ACKed under its
/// number. alice reads nothing of it, the decision is not asked, and the call
/// has dialled him once. bob takes no UPDATE: his refresh offers what the second
/// INVITE did, at the floor he stated.
#[tokio::test(start_paused = true)]
async fn a_422_is_retried_once_on_the_same_leg() {
    let (s, consulted) = dialling("own-timer-second-invite", 9).await;
    let (mut call, first) = refused_at(&s, "1200").await;
    let mut second = s.bob.receive("INVITE").await;
    let (was, again) = (first.request(), second.request().clone());
    assert_eq!(kept(&again), kept(was));
    assert_eq!(asks(&again, HeaderName::from("X-Route")), ["gold", "west"]);
    assert_eq!((again.request_uri(), again.body()), (was.request_uri(), was.body()));
    assert_eq!((was.cseq().seq(), again.cseq().seq()), (1, 2));
    assert_ne!(again.top_via().branch(), was.top_via().branch());
    assert_eq!(asks(was, HeaderName::SessionExpires), ["600"]);
    assert_eq!(asks(&again, HeaderName::SessionExpires), ["1200"]);
    assert_eq!(asks(&again, HeaderName::MinSe), ["1200"]);

    second
        .respond(200, "OK")
        .with_sdp(ANSWER_SDP)
        .with_header(WITHOUT_UPDATE.0, WITHOUT_UPDATE.1)
        .await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    assert_eq!(s.bob.receive("ACK").await.request().cseq().seq(), 2);
    assert_eq!(consulted.load(Ordering::Relaxed), 0);
    let dialled = standing(&s);
    let sent = |e: &&call::CdrEvent| e.event_type == CdrEventType::InviteSent;
    assert_eq!(dialled.cdr_events.iter().filter(sent).count(), 1);
    assert!(dialled.cdr_events.iter().all(|e| e.event_type != CdrEventType::Reject));
    assert_eq!((dialled.attempts.len(), dialled.b_legs.len()), (1, 1));
    assert_eq!(runs(&s, "b-1"), Some((1200, RefreshedBy::Us)));
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(1168));

    s.h.advance(Duration::from_secs(600)).await;
    let mut refresh = s.bob.receive("INVITE").await;
    assert_eq!(refresh.request().cseq().seq(), 3);
    assert_eq!(refresh.request().sdp(), again.sdp());
    assert_eq!(asks(refresh.request(), HeaderName::MinSe), ["1200"]);
    refresh.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice).await;
    let _report = s.finish().await;
}

/// alice hangs up as bob rings on the second INVITE: the CANCEL is that one's.
#[tokio::test(start_paused = true)]
async fn a_cancel_during_the_second_invite_cancels_that_one() {
    let (s, consulted) = dialling("own-timer-second-invite-cancelled", 9).await;
    let (mut call, _first) = refused_at(&s, "1200").await;
    let mut second = s.bob.receive("INVITE").await;
    second.respond(180, "Ringing").await;
    call.expect(180).await;
    call.cancel().await.expect(200).await;
    call.expect(487).await;
    let mut cancel = s.bob.receive("CANCEL").await;
    let (cancelled, sent) = (cancel.request(), second.request());
    assert_eq!(cancelled.cseq().seq(), 2);
    assert_eq!(cancelled.top_via().branch(), sent.top_via().branch());
    cancel.respond(200, "OK").await;
    second.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    assert_eq!(consulted.load(Ordering::Relaxed), 0);
    let _report = s.finish().await;
}
