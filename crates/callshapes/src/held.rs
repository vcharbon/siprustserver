//! The compile of an [`Establishment::Held`] call: the callee that rings at
//! once and answers when the early stages completed ([`held_callee`],
//! [`place_answer`]), the early stages themselves ([`compile_early`]), and
//! the CANCEL teardown timed against that callee ([`compile_cancel`]).

use std::time::Duration;

use scenario_harness::actor::{
    phase, ActorSpec, Barrier, BodyExpect, Branch, CtxFeed, Disposition, Expect, Goal, GoalStep,
    LegPhase, MediaState, Provisional, StateInner,
};
use scenario_harness::realcall::CallEnv;
use scenario_harness::{Agent, ANSWER_SDP};
use sip_message::generators::InDialogMethod;

use crate::plan::{
    answered, established_pred, Build, CancelAt, EarlyMethod, Establishment, Forks, Party, TRANSIT,
};

/// The held callee `bob`: it rings after `ring_after`; its answer is placed
/// later, by [`place_answer`] or [`compile_cancel`].
pub(crate) fn held_callee(
    agent: Agent,
    forks: Forks,
    reliable: bool,
    ring_after: Duration,
    feed: CtxFeed,
) -> ActorSpec {
    let tags = match forks {
        Forks::Sole => &[][..],
        Forks::Forked { tags, .. } => tags,
    };
    ActorSpec {
        role: "bob",
        agent,
        disposition: Disposition::Held,
        media: MediaState::answer(ANSWER_SDP),
        goals: vec![
            Goal::new(Barrier::None, GoalStep::Ring { forks: tags, reliable }).after(ring_after)
        ],
        invite_targets: vec![],
        via: None,
        feed,

        cseq: None,
        delayed: vec![],
        answers: Default::default(),
        side_acts: Default::default(),
        claim: None,
    }
}

/// The gate the first early request, else the answer, waits on: the caller
/// has every reliable provisional's PRACK answered, else she rang or the
/// loss model dropped a provisional of the call.
pub(crate) fn early_gate(forks: Forks, reliable: bool) -> Barrier {
    if reliable {
        let forks = u32::try_from(forks.count()).unwrap_or(u32::MAX);
        answered("early", "alice", "PRACK", forks)
    } else {
        Barrier::pred("ringing", |s| s.rang_or_ring_lost("alice"))
    }
}

/// `gate`, once the caller also heard a provisional: RFC 3261 §9.1 holds her
/// CANCEL until one arrived.
fn heard_and(gate: Barrier) -> Barrier {
    Barrier::pred(gate.name(), move |s| gate.holds(s) && s.leg("alice").heard_provisional())
}

/// `gate`, once the caller also rang, her ringing not lost first: her early
/// request names the early dialog her ringing opened (RFC 3261 §12.1.2), and
/// a lost first ringing skips it for both parties ([`ring_unheard`]), even
/// when a later fork's ringing reaches her.
fn rang_and(gate: Barrier) -> Barrier {
    let unheard = ring_unheard();
    Barrier::pred(gate.name(), move |s| gate.holds(s) && s.leg_rang("alice") && !unheard.holds(s))
}

/// The caller's ringing was lost before she rang: she knows no early dialog
/// to send an early request on.
fn ring_unheard() -> Barrier {
    Barrier::pred("ring_unheard", |s| s.leg("alice").ring_lost_unheard())
}

/// `guard`, once `role` awaits no final of a request of its own on the dialog:
/// sent beside an earlier one (a PRACK), a network holding that one lets the
/// later overtake it, and the earlier is refused for its lower CSeq (RFC 3261
/// §12.2.2).
fn own_finals_in(guard: Barrier, role: &'static str) -> Barrier {
    Barrier::pred(guard.name(), move |s| guard.holds(s) && !s.leg_awaits_own_final(role))
}

/// `count` early requests `by` sends one after another, each on the previous
/// one's 2xx and once its sender awaits no other final; the gate becomes "all
/// answered". Under unreliable provisionals
/// the caller's wait for her own ringing, and are skipped when it was lost
/// before she rang ([`ring_unheard`]); the gate then holds too.
pub(crate) fn compile_early(
    establish: Establishment,
    b: &mut Build,
    by: Party,
    method: EarlyMethod,
    count: u32,
) {
    if method == EarlyMethod::UpdateGlare {
        b.both("early_glare_done", |b, party| {
            compile_early(establish, b, party, EarlyMethod::Update, count);
        });
        return;
    }
    let role = b.role(by);
    let fork = match (by, establish) {
        (Party::Callee, Establishment::Held { forks, .. }) => forks.early_fork(),
        _ => None,
    };
    let crossing = method == EarlyMethod::UpdateCrossingPrack;
    let (method, name) = match method {
        EarlyMethod::Update | EarlyMethod::UpdateCrossingPrack | EarlyMethod::UpdateGlare => {
            (InDialogMethod::Update, "UPDATE")
        }
        EarlyMethod::Info => (InDialogMethod::Info, "INFO"),
    };
    let sent = |g: &Goal| matches!(g.step, GoalStep::EarlyRequest { method: m, .. } if m == method);
    let base =
        u32::try_from(b.goals_mut(role).iter().filter(|g| sent(g)).count()).unwrap_or(u32::MAX);
    let unheard =
        by == Party::Caller && matches!(establish, Establishment::Held { reliable: false, .. });
    for i in 0..count {
        let guard =
            if i == 0 { b.gate.clone() } else { answered("early_exchanged", role, name, base + i) };
        let guard = own_finals_in(guard, role);
        if crossing && i == 0 {
            let provisional = Provisional {
                fork,
                status: 180,
                sdp: false,
                reliable: true,
                prack_answer_after: Duration::ZERO,
            };
            b.goals_mut(role).push(Goal::new(guard.clone(), GoalStep::Provisional(provisional)));
        }
        let step = GoalStep::EarlyRequest { method, fork };
        let goal = if unheard {
            Goal::new(rang_and(guard), step).unless(ring_unheard())
        } else {
            Goal::new(guard, step)
        };
        let goal = if crossing && i == 0 { goal.after(TRANSIT * 3 / 2) } else { goal };
        b.goals_mut(role).push(goal);
    }
    if method == InDialogMethod::Update {
        b.add_renegs(role, count);
    }
    let exchanged = answered("early_exchanged", role, name, base + count);
    b.gate = if unheard {
        let skipped = ring_unheard();
        Barrier::pred("early_exchanged", move |s| exchanged.holds(s) || skipped.holds(s))
    } else {
        exchanged
    };
}

/// The held callee's answer, once the early stages completed and the ring
/// dwell elapsed; the gate becomes `established`. A no-op when no held answer
/// is pending.
pub(crate) fn place_answer(env: &CallEnv<'_>, b: &mut Build) {
    let Some(winner) = b.held_answer.take() else { return };
    let gate = b.gate.clone();
    b.callee_mut(b.winner).goals.push(
        Goal::new(gate, GoalStep::Answer { winner, loser_late_200: None }).after(env.ring_delay),
    );
    let est = established_pred(b.winner);
    b.phases.push(phase("established", est.clone()));
    b.gate = Barrier::pred("established", est);
}

/// How long the held callee waits before it rings, under a CANCEL at `at`:
/// past the CANCEL that must find it not ringing yet.
pub(crate) fn ring_after(at: CancelAt) -> Duration {
    match at {
        CancelAt::BeforeProvisional => TRANSIT * 20,
        _ => Duration::ZERO,
    }
}

/// The shortest a callee under a CANCEL rings, whatever the run states: a
/// CANCEL sent while it rings reaches it five transits past the gate, and its
/// answer leaves a transit later ([`compile_cancel`]).
const RINGS_UNDER_A_CANCEL: Duration = TRANSIT.saturating_mul(6);

/// The caller's BYE on her early dialog, half a hop behind her CANCEL: it
/// crosses the 487, which leaves the SUT when the CANCEL arrives.
///
/// - An answer ahead of the BYE leaves no early dialog to end: none is sent.
/// - The 487 ended the dialog the BYE names: 481 (RFC 3261 §12.3, §12.2.2). A
///   CANCEL lost, or crossed by the answer, ended nothing before the BYE, and
///   any final to it will do. Pending, this reception also keeps the goals the
///   487 ends the call with.
/// - The call lasts until her INVITE drew its final: her BYE's 200 ends the
///   dialog, not the INVITE's client transaction (§17.1.1).
fn bye_behind_the_cancel(b: &mut Build) {
    let answered = |s: &StateInner| s.leg_ref("alice").is_some_and(|l| l.was_confirmed());
    let not_cancelled = move |s: &StateInner| {
        answered(s) || s.leg_ref("alice").is_some_and(|l| l.lost_request("CANCEL"))
    };
    let bye = GoalStep::EarlyRequest { method: InDialogMethod::Bye, fork: None };
    let refused = GoalStep::ExpectResponse {
        status: 481,
        cseq_method: Some("BYE".to_string()),
        body: BodyExpect::Any,
        early: None,
        ack_body: None,
        matcher: None,
    };
    b.caller_goals.extend([
        Goal::new(Barrier::None, bye).after(TRANSIT / 2).until(Barrier::pred("answered", answered)),
        Goal::new(Barrier::None, refused).until(Barrier::pred("not_cancelled", not_cancelled)),
    ]);
    b.phases.push(phase("invite_final", move |s| {
        answered(s) || s.leg_ref("alice").is_some_and(|l| l.first_final().is_some())
    }));
}

/// The network lost a copy of a CANCEL of the call, on whichever leg.
pub(crate) fn cancel_lost() -> Barrier {
    Barrier::pred("cancel_lost", |s| s.request_lost("CANCEL"))
}

/// The caller's CANCEL at `at`, then her BYE should an answer cross it; the
/// held callee answers on the same gate the CANCEL is timed from.
///
/// From the gate G, the callee's 2xx leaves at G + ring and the SUT relays it
/// at G + ring + T (T: [`TRANSIT`]); a CANCEL leaving the caller at G + d
/// reaches the SUT at G + d + T and the callee at G + d + 2T. Every CANCEL
/// also waits for a provisional at the caller (§9.1). A callee yet to answer
/// when a CANCEL is lost rings on until its repeat arrives, T1 later: an
/// answer timed there would tie with it.
pub(crate) fn compile_cancel(env: &CallEnv<'_>, b: &mut Build, at: CancelAt) {
    let ring = env.ring_delay.max(RINGS_UNDER_A_CANCEL);
    let trying = Barrier::pred("trying", |s| s.leg("alice").heard_provisional());
    let gate = heard_and(b.gate.clone());
    // The SUT's 100 Trying reaches the caller at 2T, the callee's relayed
    // provisional (rung at 2T) at 4T.
    let (guard, dwell, expect) = match at {
        CancelAt::BeforeProvisional => (trying, TRANSIT, Expect::one(Branch::ABANDONED)),
        CancelAt::CrossingProvisional => (trying, TRANSIT * 3 / 2, Expect::one(Branch::ABANDONED)),
        CancelAt::AfterProvisional | CancelAt::AfterProvisionalThenEarlyBye => {
            (gate, TRANSIT * 3, Expect::one(Branch::ABANDONED))
        }
        CancelAt::CrossingFinal => {
            const ENDINGS: &[Branch] = &[Branch::ABANDONED, Branch::ANSWERED_DESPITE_CANCEL];
            (gate, ring - TRANSIT * 3 / 2, Expect::of(ENDINGS))
        }
        CancelAt::AfterFinal => {
            (gate, ring + TRANSIT / 2, Expect::one(Branch::ANSWERED_DESPITE_CANCEL))
        }
    };
    b.caller_goals.push(Goal::new(guard, GoalStep::Cancel { stated: Vec::new() }).after(dwell));
    if at == CancelAt::AfterProvisionalThenEarlyBye {
        bye_behind_the_cancel(b);
    }
    // An answer that crossed the CANCEL confirmed the call: hang up (RFC 3261
    // §15). After a 487 the accepted ending drops this goal.
    let answered_or_ended = |s: &StateInner| s.leg_at_least("alice", LegPhase::Confirmed);
    b.caller_goals
        .push(Goal::new(Barrier::pred("answered", answered_or_ended), GoalStep::ByeIfConfirmed));
    if let Some(winner) = b.held_answer.take() {
        let gate = b.gate.clone();
        let answer = GoalStep::Answer { winner, loser_late_200: None };
        let answer = Goal::new(gate, answer).after(ring).until(cancel_lost());
        b.callee_mut(b.winner).goals.push(answer);
    }
    b.expect = expect;
}
