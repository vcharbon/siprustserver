//! A service whose rule re-arms its own timer for ever, on an answered call
//! whose parties send nothing: the stack's own events alone run the call away.
//! The events limit ends the call, the messages limit never: no message of a
//! peer's is behind the loop. Both parties get the stack's BYE and the call is
//! reaped with one CDR.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};

/// The `Reason` of the BYEs past the events limit (RFC 3326 §2).
const EVENTS_REASON: &str = "SIP;cause=503;text=\"event-cap-exceeded\"";

/// The time the loop is given: at [`every`](looping::EVERY_MS) more fires than
/// the default events limit takes, inside one keepalive interval.
const LOOPED: Duration = Duration::from_secs(110);

/// A keepalive interval no fire of which falls inside [`LOOPED`].
const KEEPALIVE_SEC: i64 = 300;

/// The looping service.
mod looping {
    use b2bua::rules::{
        Effect, Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult,
        ServiceSeed, TimerDelay,
    };
    use b2bua::{define_service, sm_rule};
    use call::{TimerKey, TimerType};

    /// The period of the loop.
    pub const EVERY_MS: i64 = 100;
    const TICK: TimerType = TimerType::service(LOOPING, "tick");

    define_service! {
        id: "looping",
        machine: LOOPING,
        states: LoopState { Turning },
        init: |_call: &RuleCall| {
            Some(ServiceSeed::new(LoopState::Turning.label()).with_actions(vec![rearm()]))
        },
        rules: [ on_tick() ],
    }

    fn rearm() -> RuleAction {
        RuleAction::arm(TimerKey::call(TICK), TimerDelay::millis(EVERY_MS))
    }

    fn on_tick() -> RuleDefinition {
        sm_rule! {
            id: "looping-tick",
            machine: LOOPING,
            active: [ LoopState::Turning ],
            transitions: [],
            effects: [
                Effect::GuardTimer {
                    timer: TICK,
                    scope: call::TimerScopeKind::Call,
                    label: "re-arm the tick",
                },
            ],
            matcher: Match::timer().timer_type(TICK),
            handle: |_ctx: &RuleContext| Some(RuleHandleResult::new(vec![rearm()])),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_loop_of_the_stacks_own_timer_ends_on_the_events_limit() {
    let s = B2buaScene::with_b2bua("own-timer-loop", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .services(vec![looping::service_def()])
            .tune(|c| c.keepalive_interval_sec = KEEPALIVE_SEC)
    })
    .await;
    let _dialog = s.establish().await;
    s.h.advance(LOOPED).await;

    for agent in [&s.alice, &s.bob] {
        let mut bye = agent.receive("BYE").await;
        let reason = bye.request().headers().iter().find(|h| h.name.eq_ignore_ascii_case("Reason"));
        assert_eq!(reason.map(|h| h.value.as_str()), Some(EVENTS_REASON));
        bye.respond(200, "OK").await;
    }
    assert_eq!(s.b2bua.metrics().message_cap_terminated_total(), 0, "no message ran the call away");
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    s.finish().await;
}
