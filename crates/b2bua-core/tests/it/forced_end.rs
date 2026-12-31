//! The forced end of a call going away, past twice a limit of its window or on
//! a reaper's verdict: what the call still holds to send leaves first, a BYE
//! waiting behind the ACK of this stack's 2xx (RFC 3261 §15), behind its own
//! NOTIFY, or for a caller who may hold a 2xx (ADR-0055 §4); then the call is
//! over, whatever it held, and says so once in its CDR. No party is left in a
//! dialog nobody ends.

use b2bua_core::reaper_verdict::{
    OUTCOME_FATAL, OUTCOME_MESSAGE_BUDGET, OUTCOME_MESSAGE_CAP, OUTCOME_STALE,
};
use b2bua_core::turn_driver::{Driver, Outcome, Session, Step};
use call::{CallModelState, CdrEventType, TimerType};
use sip_message::Method;

use crate::calls::{bridged, ringing};

/// A call going away, the requests it still holds to send, by leg, and the
/// final its caller is owed.
struct GoingAway {
    name: &'static str,
    reach: fn(&Driver) -> Session<'_>,
    held: &'static [(&'static str, &'static str)],
    owed: &'static [u16],
}

/// The `/call/refer` consult's `outcome` for bob's transfer to carol.
fn consulted(outcome: &'static str) -> [Step; 2] {
    let payload = match outcome {
        "allow" => serde_json::json!({"destination": {"host": "127.0.0.1", "port": 5071}}),
        _ => serde_json::json!({"code": 403, "reason": "Forbidden"}),
    };
    [Step::Sends("b-1", Method::Refer), Step::ReferAnswers { outcome, payload }]
}

const STATES: &[GoingAway] = &[
    GoingAway {
        name: "her BYE waits for her ACK",
        reach: |driver| {
            let mut call = ringing(driver);
            call.run([Step::Answers("b-1", 200), Step::Sends("b-1", Method::Bye)]);
            call
        },
        held: &[("a", "BYE")],
        owed: &[],
    },
    GoingAway {
        name: "his BYE waits behind the NOTIFY of his transfer",
        reach: |driver| {
            let mut call = bridged(driver);
            call.run(consulted("allow")).run([Step::Sends("a", Method::Bye)]);
            call
        },
        held: &[("b-1", "BYE")],
        owed: &[],
    },
    GoingAway {
        name: "his BYE waits behind two NOTIFYs of a refused transfer",
        reach: |driver| {
            let mut call = bridged(driver);
            call.run(consulted("reject")).run([Step::Sends("a", Method::Bye)]);
            call
        },
        held: &[("b-1", "NOTIFY"), ("b-1", "BYE")],
        owed: &[],
    },
    GoingAway {
        name: "he hung up ahead of the NOTIFY that ends his subscription",
        reach: |driver| {
            let mut call = bridged(driver);
            call.run(consulted("reject")).run([Step::Sends("b-1", Method::Bye)]);
            call
        },
        held: &[("b-1", "NOTIFY")],
        owed: &[],
    },
    GoingAway {
        name: "his BYE crossed the one that waits behind the NOTIFY",
        reach: |driver| {
            let mut call = bridged(driver);
            call.run(consulted("reject"));
            call.run([Step::Sends("a", Method::Bye), Step::Sends("b-1", Method::Bye)]);
            call
        },
        held: &[("b-1", "NOTIFY")],
        owed: &[],
    },
    GoingAway {
        name: "his INVITE is CANCELled, hers unanswered",
        reach: |driver| {
            let unanswered = ringing(driver).call().a_leg.clone();
            let mut call = ringing(driver);
            call.run([Step::AliceCancels]);
            let mut record = call.call().clone();
            record.a_leg = unanswered;
            call.revert_to(record);
            call
        },
        held: &[],
        owed: &[503],
    },
    GoingAway {
        name: "she may hold a 2xx another node relayed",
        reach: |driver| {
            let mut call = ringing(driver);
            call.lose([Step::Answers("b-1", 200)]).copy_served(true);
            call.run([Step::Sends("b-1", Method::Bye)]);
            call
        },
        held: &[("a", "BYE")],
        owed: &[],
    },
    GoingAway {
        name: "both BYEs left, unanswered",
        reach: |driver| {
            let mut call = bridged(driver);
            call.run([Step::Reaper(OUTCOME_FATAL)]);
            call
        },
        held: &[],
        owed: &[],
    },
    GoingAway {
        name: "his CANCEL left, unanswered",
        reach: |driver| {
            let mut call = ringing(driver);
            call.run([Step::AliceCancels]);
            call
        },
        held: &[],
        owed: &[],
    },
    GoingAway {
        name: "his CANCEL waits in the transaction for a first response",
        reach: |driver| {
            let mut call = driver.dial();
            call.run([Step::AliceCancels]);
            call
        },
        held: &[],
        owed: &[],
    },
];

/// How `call`, reached as `state` and forced to its end in its last turn, its
/// CDR at `before` lines ahead of it, departs from what `state` says.
fn departures(state: &GoingAway, call: &Session<'_>, before: usize) -> Vec<String> {
    let Some(turn) = call.turns().last() else { return vec!["no turn".to_string()] };
    let sent: Vec<(&str, String)> = ["a", "b-1"]
        .into_iter()
        .flat_map(|leg| turn.methods_to(leg).into_iter().map(move |(method, _)| (leg, method)))
        .collect();
    let answered = turn.statuses_to("a");
    let held: Vec<(&str, String)> = state.held.iter().map(|(l, m)| (*l, m.to_string())).collect();
    let call = call.call();
    let closing = call.cdr_events[before..].iter();
    let closing = closing.filter(|e| e.event_type == CdrEventType::Bye).count();
    let (armed, reads) = (call.timers.len(), call.state);
    let checks = [
        (sent != held, format!("sends {sent:?}, holding {held:?}")),
        (answered != state.owed, format!("answers her {answered:?}, owing {:?}", state.owed)),
        (reads != CallModelState::Terminated, format!("reads {reads:?}")),
        (armed != 0, format!("keeps {armed} timers armed")),
        (closing != 1, format!("closes its CDR in {closing} lines")),
    ];
    checks.into_iter().filter(|(departs, _)| *departs).map(|(_, what)| what).collect()
}

fn assert_none(departures: &[String]) {
    assert!(departures.is_empty(), "{} rows:\n{}", departures.len(), departures.join("\n"));
}

/// Each state under each verdict that forces a call going away.
#[test]
fn a_verdict_on_a_call_going_away_sends_what_it_holds_and_ends_it() {
    let driver = Driver::new();
    let mut found = Vec::new();
    for state in STATES {
        for verdict in [OUTCOME_FATAL, OUTCOME_STALE, OUTCOME_MESSAGE_CAP, OUTCOME_MESSAGE_BUDGET] {
            let mut call = (state.reach)(&driver);
            assert_eq!(call.call().state, CallModelState::Terminating, "{}", state.name);
            let before = call.call().cdr_events.len();
            call.run([Step::Reaper(verdict)]);
            let departs = departures(state, &call, before);
            found.extend(departs.iter().map(|what| format!("{}, {verdict}: {what}", state.name)));
        }
    }
    assert_none(&found);
}

/// An event no rule reads.
fn unread() -> Step {
    let (topic, outcome, payload) = ("nobody's", "none", serde_json::Value::Null);
    Step::Internal { leg: "a", topic, outcome, payload }
}

/// Each state as one more event takes the call past twice the events of a
/// window: the call ends in that turn, and the event behind it finds no call.
#[test]
fn a_call_going_away_past_twice_its_events_sends_what_it_holds_and_ends_once() {
    let driver = Driver::new();
    let mut found = Vec::new();
    for state in STATES {
        let mut call = (state.reach)(&driver);
        let limit = i64::try_from(driver.config().max_events_per_call).expect("a count");
        let mut record = call.call().clone();
        record.event_count = Some(2 * limit);
        let before = record.cdr_events.len();
        call.revert_to(record);
        call.turned(unread());
        let mut departs = departures(state, &call, before);
        if !matches!(call.try_step(unread()), Outcome::Nothing) {
            departs.push("takes a further event".to_string());
        }
        found.extend(departs.iter().map(|what| format!("{}: {what}", state.name)));
    }
    assert_none(&found);
}

/// A deployment that waits for an ACK past the teardown's own backstop: the
/// backstop ends the call, and the BYE that waited for the ACK leaves with it.
#[test]
fn the_teardowns_backstop_sends_the_bye_that_still_waits_for_an_ack() {
    let driver = Driver::new().with_config(|c| c.ack_timeout_sec = 60);
    let mut call = ringing(&driver);
    call.run([Step::Answers("b-1", 200), Step::Sends("b-1", Method::Bye)]);
    let turn = call.turned(Step::Fires(TimerType::TerminatingTimeout));
    let sent: Vec<String> = turn.methods_to("a").into_iter().map(|(method, _)| method).collect();
    assert_eq!(sent, ["BYE"], "the BYE she is owed");
    assert_eq!(call.call().state, CallModelState::Terminated);
}
