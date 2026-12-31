//! The stack's own session timer in the record (ADR-0094): what a route states
//! per side, what a leg runs and its two deadlines survive the positional codec
//! (ADR-0008), and two copies that differ in one of them are not the same state.

use crate::common::representative_call;
use call::features::{
    Crossing, FeatureActivations, MediaBeforeAnswer, MediaInterfaces, MediaSource, MediaSources,
    SessionTimer, SessionTimers,
};
use call::helpers::same_state;
use call::{
    AskedSessionTimer, Call, CallBodyCodec, LegSessionTimer, MsgpackCodec, RefreshedBy,
    RunningSessionTimer, TimerEntry, TimerKey, TimerType,
};

const TEN_MINUTES: SessionTimer = SessionTimer { interval_sec: 600, min_se_sec: 90 };

fn through_the_codec(call: &Call) -> Call {
    let codec = MsgpackCodec::new();
    codec.decode(&codec.encode(call).expect("encodes")).expect("decodes")
}

/// The representative call, this stack refreshing its callee's leg, a re-INVITE
/// of the callee's open.
fn refreshing() -> Call {
    let mut call = representative_call();
    let mut timer = LegSessionTimer::new(TEN_MINUTES);
    timer.running = Some(RunningSessionTimer { interval_sec: 600, refresher: RefreshedBy::Us });
    timer.min_se_seen = 120;
    timer.peer_takes_update = true;
    timer.refused = 1;
    timer.note_asked(asked(7));
    call.b_legs[0].session_timer = Some(Box::new(timer));
    for (timer_type, fire_at) in [
        (TimerType::SessionRefresh, 1_779_440_342_000),
        (TimerType::SessionExpiry, 1_779_440_610_000),
    ] {
        let key = TimerKey::leg(timer_type, "b-1");
        call.timers.push(TimerEntry { key, generation: 3, fire_at });
    }
    call
}

fn asked(cseq: i64) -> AskedSessionTimer {
    AskedSessionTimer {
        cseq,
        takes_part: true,
        interval_sec: Some(1800),
        min_se_sec: None,
        refresher: Some(RefreshedBy::Peer),
    }
}

/// A leg's running timer and its two deadlines read back as written, the leg
/// beside it running none.
#[test]
fn a_running_leg_round_trips() {
    let call = refreshing();
    let read = through_the_codec(&call);
    assert_eq!(read, call);
    assert_eq!(read.a_leg.session_timer, None);
    let timer = read.b_legs[0].session_timer.as_deref().expect("the callee's leg runs one");
    assert_eq!(timer.running.map(|r| (r.interval_sec, r.refresher)), Some((600, RefreshedBy::Us)));
    assert_eq!(timer.asked, [asked(7)]);
}

/// Each combination of a route's trailing features, the session timers after
/// every media feature, reads back at its own position.
#[test]
fn a_routes_timers_round_trip_beside_every_combination_of_the_media_features() {
    let timers = SessionTimers { caller: None, callee: Some(TEN_MINUTES) };
    for stated in 0..16u8 {
        let mut call = representative_call();
        let features = call.features.as_mut().expect("features");
        features.media_sources = (stated & 1 != 0)
            .then_some(MediaSources { caller: MediaSource::Learned, callee: MediaSource::Stated });
        features.media_before_answer = (stated & 2 != 0).then_some(MediaBeforeAnswer {
            from_caller: Crossing::Withheld,
            from_callee: Crossing::Allowed,
        });
        features.media_interfaces = (stated & 4 != 0)
            .then(|| MediaInterfaces { caller: Some("inner".into()), callee: None });
        features.session_timers = (stated & 8 != 0).then_some(timers);
        assert_eq!(through_the_codec(&call), call, "{stated:04b}");
    }
}

/// In JSON the timers are named by side, no absent media feature written with
/// them, and a route stating none writes nothing of them.
#[test]
fn the_timers_are_named_in_json_and_absent_when_unstated() {
    let mut features = representative_call().features.expect("features");
    let unstated = serde_json::to_string(&features).expect("JSON");
    assert!(!unstated.contains("session_timers"), "{unstated}");
    features.session_timers = Some(SessionTimers { caller: Some(TEN_MINUTES), callee: None });
    let stated = serde_json::to_string(&features).expect("JSON");
    let wire =
        r#","session_timers":{"caller":{"interval_sec":600,"min_se_sec":90},"callee":null}}"#;
    assert!(stated.ends_with(wire), "{stated}");
    for absent in ["media_sources", "media_before_answer", "media_interfaces"] {
        assert!(!stated.contains(absent), "{absent}: {stated}");
    }
    let read: FeatureActivations = serde_json::from_str(&stated).expect("reads");
    assert_eq!(read, *features);
}

/// The timers are each route's own: a later route stating none runs none.
#[test]
fn a_later_route_inherits_no_timer() {
    let mut standing = representative_call().features.expect("features");
    standing.session_timers = Some(SessionTimers { caller: Some(TEN_MINUTES), callee: None });
    let mut later = representative_call().features.expect("features");
    later.latch_call_lifetime(Some(&standing));
    assert_eq!(later.session_timers, None);
}

/// Every part of a leg's timer is compared, and so are its deadlines: a refresh
/// is a write a backup takes.
#[test]
fn a_legs_timer_and_its_deadlines_are_compared() {
    let before = refreshing();
    assert!(same_state(&before, &before.clone()));
    let differs = |what: &str, change: fn(&mut LegSessionTimer)| {
        let mut after = before.clone();
        change(after.b_legs[0].session_timer.as_mut().expect("the callee's leg runs one"));
        assert!(!same_state(&before, &after), "{what}");
    };
    differs("the interval", |t| t.running.as_mut().expect("running").interval_sec = 900);
    differs("the role", |t| t.running.as_mut().expect("running").refresher = RefreshedBy::Peer);
    differs("the timer stopped", |t| t.running = None);
    differs("a request asking", |t| t.asked.clear());
    for moved in [TimerType::SessionRefresh, TimerType::SessionExpiry] {
        let mut after = before.clone();
        let entry = after.timers.iter_mut().find(|t| *t.timer_type() == moved).expect("armed");
        entry.fire_at += 1;
        assert!(!same_state(&before, &after), "{moved:?}");
    }
}

/// A leg keeps what two requests of its party ask: a third drops the oldest, a
/// copy of a request it keeps replaces it.
#[test]
fn a_leg_keeps_the_two_latest_requests_asking() {
    let mut timer = LegSessionTimer::new(TEN_MINUTES);
    let kept = |timer: &LegSessionTimer| timer.asked.iter().map(|a| a.cseq).collect::<Vec<_>>();
    for cseq in [1, 2, 1] {
        timer.note_asked(asked(cseq));
    }
    assert_eq!(kept(&timer), [2, 1]);
    timer.note_asked(AskedSessionTimer { interval_sec: Some(600), ..asked(2) });
    assert_eq!(kept(&timer), [1, 2]);
    assert_eq!(timer.asked[1].interval_sec, Some(600));
    timer.note_asked(asked(3));
    assert_eq!(kept(&timer), [2, 3]);
}
