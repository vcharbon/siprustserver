//! What retiring a call's ladders costs: in proportion to the provisionals it
//! showed over its life, never to their square; and what it ends.

use call::helpers::Scope;
use call::testkit::dialled_leg;
use call::{
    CSeq, Call, Ceased, Ladder, Obligation, Provisional, ProvisionalId, RSeq, ResponderAck, Shown,
    TimerEntry, TimerKey, TimerType,
};

use crate::config::B2buaConfig;
use crate::effects::{CriticalStateEffect, HandlerEffects};
use crate::rule_fixture::executor;
use crate::turn_scope::TurnScope;

/// The provisional a callee raised as the `n`th of its leg `b-1`, shown to
/// the caller under the tag `face`, its ladder `ladder`.
fn shown(n: u32, ladder: Ladder) -> Provisional {
    Provisional {
        id: ProvisionalId {
            leg: "b-1".into(),
            responder_tag: "fork".into(),
            invite_cseq: CSeq(1),
            rseq: RSeq(n),
        },
        responder_sdp: false,
        responder: ResponderAck::OwnPrack,
        shown: Some(Shown {
            tag: "face".into(),
            rseq: RSeq(n),
            invite_cseq: CSeq(1),
            carried_sdp: false,
            ladder,
        }),
    }
}

/// A call that showed its caller `n` provisionals, the last not yet sent.
fn call_that_showed(n: u32) -> Call {
    let config = B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    let (invite, src) = (crate::test_call::invite("retire"), crate::test_call::src());
    let mut call = crate::initial_invite::build_initial_call(&invite, src, &config, &mut ids, 0);
    call.b_legs.push(dialled_leg("b-1", "own-1"));
    call.provisionals = (1..n).map(|k| shown(k, Ladder::Acknowledged)).collect();
    call.provisionals.push(shown(n, Ladder::Unsent));
    call
}

/// `scope` of `call` retired, with the keys of the timers it cancelled.
fn retired(call: &mut Call, scope: Scope<'_>) -> Vec<TimerKey> {
    let (config, mut turn) = (B2buaConfig::default(), TurnScope::of(sip_ids::TurnIds::fixed(1)));
    let mut fx = HandlerEffects::new();
    executor(&config, &mut turn).retire(call, &mut fx, scope);
    let cancelled = |e: CriticalStateEffect| match e {
        CriticalStateEffect::CancelTimer { key } => Some(key),
        _ => None,
    };
    fx.critical.into_iter().filter_map(cancelled).collect()
}

fn assert_linear(scope: Scope<'_>) {
    let cost = |n| {
        let mut call = call_that_showed(n);
        insn_counter::least_of_three(|| retired(&mut call, scope.clone()))
            .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(200), cost(800));
    assert!(many <= 5 * few, "{few} instructions over 200 provisionals, {many} over 800");
}

#[test]
fn a_calls_provisionals_are_retired_in_linear_time() {
    assert_linear(Scope::Call);
}

#[test]
fn a_legs_provisionals_are_retired_in_linear_time() {
    assert_linear(Scope::Leg("b-1"));
}

/// The call's end takes the timers of every ladder, an acknowledged one's
/// left behind included, and ceases the ladder still running; the
/// acknowledged ones stand.
#[test]
fn the_calls_end_ceases_the_ladders_still_running() {
    let mut call = call_that_showed(3);
    let timer = |timer_type, n| TimerEntry {
        key: TimerKey::obligation(
            timer_type,
            Obligation::AwaitPrack { tag: "face".into(), rseq: RSeq(n) },
        ),
        generation: 1,
        fire_at: 500,
    };
    call.timers = vec![timer(TimerType::Rung, 3), timer(TimerType::Rung, 1)];
    let mut left: Vec<TimerKey> = call.timers.iter().map(|t| t.key.clone()).collect();
    for key in retired(&mut call, Scope::Call) {
        left.retain(|k| *k != key);
    }
    assert!(left.is_empty(), "every ladder's timer is cancelled: {left:?} left");
    assert!(call.timers.is_empty());
    let ladders: Vec<&Ladder> =
        call.provisionals.iter().filter_map(|p| p.shown.as_ref()).map(|s| &s.ladder).collect();
    let ceased = Ladder::Ceased(Ceased::Final);
    assert_eq!(ladders, [&Ladder::Acknowledged, &Ladder::Acknowledged, &ceased]);
}
