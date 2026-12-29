//! The held-callee mutation: a plain answering callee becomes a held one with
//! drawn forks, reliability and timing, and the caller may CANCEL at a drawn
//! moment.

use std::time::Duration;

use scenario_harness::actor::{
    ActorCall, Barrier, Disposition, ForkWinner, Goal, GoalStep, LegPhase, StateInner,
};

use crate::{FuzzConfig, Rng};

const FORKS2: &[&str] = &["fk1", "fk2"];
const FORKS3: &[&str] = &["fk1", "fk2", "fk3"];

/// Whether `d` answers on its own, and reliably (RFC 3262).
fn plain_answer(d: &Disposition) -> Option<bool> {
    match d {
        Disposition::Answer | Disposition::RingThenAnswer { .. } => Some(false),
        Disposition::ReliableAnswer => Some(true),
        _ => None,
    }
}

/// Hold the plain answering callees among `roles` that have no goals of their
/// own, each with 60 % chance: it rings (unforked, two or three forks) within
/// 400 ms, reliably when it answered reliably or, `reliable_ok` (the leg is
/// offered 100rel), with 40 % chance, then answers within 1.2 s on a drawn
/// fork or on one that never rang; with two or more forks, a losing rung fork
/// answers once the winner is ACKed a fifth of the time (RFC 3261 §13.2.2.4). Returns
/// whether any held callee rings reliably.
pub fn hold_callees(
    rng: &mut Rng,
    call: &mut ActorCall,
    roles: &[&str],
    reliable_ok: bool,
    notes: &mut Vec<String>,
) -> bool {
    let mut any_reliable = false;
    for actor in &mut call.actors {
        let Some(was_reliable) = plain_answer(&actor.disposition) else { continue };
        if !roles.contains(&actor.role) || !actor.goals.is_empty() || rng.chance(40) {
            continue;
        }
        let tags: &'static [&'static str] = match rng.below(3) {
            0 => &[],
            1 => FORKS2,
            _ => FORKS3,
        };
        let reliable = was_reliable || (reliable_ok && rng.chance(40));
        any_reliable |= reliable;
        let winner = match tags {
            [] => None,
            _ if rng.chance(25) => Some(ForkWinner::Unrung),
            _ => Some(ForkWinner::Tag(rng.pick(tags))),
        };
        let losers: Vec<&'static str> =
            tags.iter().copied().filter(|t| winner != Some(ForkWinner::Tag(t))).collect();
        let loser_late_200 = (tags.len() >= 2 && rng.chance(20)).then(|| *rng.pick(&losers));
        actor.disposition = Disposition::Held;
        actor.goals = vec![
            Goal::new(Barrier::None, GoalStep::Ring { forks: tags, reliable })
                .after(Duration::from_millis(rng.below(400))),
            Goal::new(Barrier::None, GoalStep::Answer { winner, loser_late_200 })
                .after(Duration::from_millis(rng.below(1200))),
        ];
        notes.push(format!(
            "held({}):forks={} reliable={reliable} winner={winner:?} late200={loser_late_200:?}",
            actor.role,
            tags.len()
        ));
    }
    any_reliable
}

/// The earliest a caller CANCELs on a lossy network: two lost copies of the
/// INVITE recovered (T1 then 2·T1, RFC 3261 §17.1.1.2) and a 300 ms margin, so
/// every callee the relay dials was reached first. Sooner, a callee the
/// relay never reached is released while its INVITE is still resent.
pub const CANCEL_AFTER_LOSS: Duration = Duration::from_millis(1800);

/// The caller CANCELs within 3 s of its first provisional (from
/// [`CANCEL_AFTER_LOSS`] on a lossy network), unless the call is confirmed by
/// then (RFC 3261 §9.1), named in `notes`. Past it, or past the answer, she asks
/// nothing more on her early dialogs, which its 487 or the 2xx ends.
pub(crate) fn cancel(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let caller = scenario_harness::actor::originating_role(&call.actors);
    let Some(actor) = call.actors.iter_mut().find(|a| a.role == caller) else { return };
    let earliest = if config.lossy { CANCEL_AFTER_LOSS.as_millis() as u64 } else { 0 };
    let at = Duration::from_millis(earliest + rng.below(3000 - earliest));
    let provisional = move |s: &StateInner| s.leg(caller).heard_provisional();
    let confirmed = move |s: &StateInner| s.leg_at_least(caller, LegPhase::Confirmed);
    let cancel = Goal::new(
        Barrier::pred("fz_provisional", provisional),
        GoalStep::Cancel { stated: vec![] },
    )
    .after(at)
    .unless(Barrier::pred("fz_confirmed", confirmed));
    let place = 1.min(actor.goals.len());
    actor.goals.insert(place, cancel);
    for goal in actor.goals.iter_mut().skip(place).filter(|goal| is_early(&goal.step)) {
        let past = goal.until.take();
        let cancelled = move |s: &StateInner| {
            s.leg(caller).cancel_sent()
                || confirmed(s)
                || past.as_ref().is_some_and(|past| past.holds(s))
        };
        goal.until = Some(Barrier::pred("fz_cancelled", cancelled));
    }
    notes.push(format!("cancel+{}ms", at.as_millis()));
}

/// Whether `step` asks something on a caller's early dialog.
fn is_early(step: &GoalStep) -> bool {
    matches!(
        step,
        GoalStep::EarlyRequest { .. } | GoalStep::EarlyInfo { .. } | GoalStep::UpdateEarly
    )
}

/// Every INVITE of `call` offers `100rel` (RFC 3262 §3), so a reliable
/// provisional is legal on every leg it reaches.
pub fn offer_100rel(call: &mut ActorCall) {
    for g in call.actors.iter_mut().flat_map(|a| a.goals.iter_mut()) {
        if let GoalStep::Invite { plan: Some(plan), .. } = &mut g.step {
            let offered = plan
                .headers
                .iter()
                .any(|(h, v)| h.eq_ignore_ascii_case("Supported") && v.contains("100rel"));
            if !offered {
                *plan = plan.clone().with_supported_100rel();
            }
        }
    }
}
