//! The failover shape under the fuzzer: the cell a call's seed draws among
//! those of [`callshapes::failover`], and the wrap that fuzzes it.

use std::sync::Arc;

use callshapes::failover::{
    cells, refusals, Cell, Crossing, Failover, System, CANCELLED, FIRST, REFUSALS, SECOND,
};
use callshapes::shapes::default_binder;

use crate::{Dim, FuzzConfig, FuzzWrap, Policy, Refusal, Requester, Rng};

/// The shape's id.
pub const FAILOVER_ID: &str = "fz_failover";

/// The cell the call of `seed` draws on a system that fails over on
/// `failover_on`: each dimension in turn, evenly among the values the ones
/// before it leave, so a value few cells hold is drawn as often as another.
pub fn cell_of(seed: u64, failover_on: &[u16]) -> Cell {
    let mut rng = Rng::new(seed).fork("failover");
    let mut left = cells(failover_on);
    narrow(&mut rng, &mut left, |c| c.fails);
    narrow(&mut rng, &mut left, |c| c.crossing);
    narrow(&mut rng, &mut left, |c| c.before);
    narrow(&mut rng, &mut left, |c| c.outcome);
    let cell = *rng.pick(&left);
    Cell {
        refusal: *rng.pick(&refusals(cell.fails, failover_on)),
        second_refusal: *rng.pick(&REFUSALS),
        ..cell
    }
}

/// Keep of `left` the cells of one of its values of `dimension`.
fn narrow<T: PartialEq + Copy>(rng: &mut Rng, left: &mut Vec<Cell>, dimension: fn(&Cell) -> T) {
    let mut values: Vec<T> = Vec::new();
    for value in left.iter().map(dimension) {
        if !values.contains(&value) {
            values.push(value);
        }
    }
    let kept = *rng.pick(&values);
    left.retain(|cell| dimension(cell) == kept);
}

/// `config` as a failover call draws from it: a message lost by name on any of
/// its three legs, and no re-attempt of the caller's INVITE, whose own draw of
/// the first destination's final knows no second one. Each destination rings
/// for a few seconds at most: the call sets up twice within one wait.
pub fn config(config: FuzzConfig) -> FuzzConfig {
    FuzzConfig {
        lost_legs: &[None, Some(FIRST), Some(SECOND)],
        prack_hold_max_ms: config.prack_hold_max_ms.min(600),
        train_max: config.train_max.min(10),
        ..config
    }
    .with(Dim::Reattempt, 0)
}

/// The finals the caller's UPDATE of `cell` may meet: it rides the early dialog
/// of a first destination that failed, which nobody answers for any more, and
/// may cross that failure (RFC 3261 §12.2.2, §15.1.2; RFC 3311 §5.2).
pub fn refused(cell: &Cell) -> Vec<Refusal> {
    let crosses = matches!(cell.crossing, Crossing::UpdateAhead | Crossing::UpdateBehind);
    let finals: &[u16] = if crosses { &[481, 487, 491, 500] } else { &[] };
    finals.iter().map(|code| (Requester::Caller, "UPDATE", *code, None)).collect()
}

/// The call of `seed`, playing `cell` through `system`, under `config`
/// ([`config()`]).
pub fn wrap(seed: u64, cell: Cell, system: System, config: FuzzConfig) -> FuzzWrap {
    FuzzWrap {
        id: FAILOVER_ID,
        inner: Arc::new(Failover { id: FAILOVER_ID, cell, system, binder: default_binder() }),
        policy: Policy {
            cancel_endings: Some(CANCELLED),
            callee_reliable: false,
            callee_roles: &[SECOND],
        },
        config: FuzzConfig { call_seed: Some(seed), ..self::config(config) },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use callshapes::failover::{Outcome, FAILOVER_ON};
    use scenario_harness::actor::{ActorScenario, GoalStep, Observation, ObservedState};
    use scenario_harness::realcall::{CallEnv, LostMessage};
    use scenario_harness::Harness;

    use super::*;

    /// A second destination the caller CANCELs across the switch drops its
    /// answer once a CANCEL is lost, however it answers; one she lets answer
    /// does so whatever CANCEL the first destination's leg lost.
    #[tokio::test(start_paused = true)]
    async fn a_second_destination_cancelled_drops_its_answer_on_a_lost_cancel() {
        let h = Harness::new("failover-cancel-lost");
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let bob2 = h.agent("bob2", "127.0.0.1:5090").await;
        let env =
            CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", "t").with_bob2(&bob2);
        let lost = ObservedState::new();
        let message = LostMessage {
            leg: Some(FIRST.into()),
            inbound: true,
            method: Some("CANCEL".into()),
            status: None,
            cseq_method: "CANCEL".into(),
            sdp: false,
            reliable: false,
            to_tag: String::new(),
            call_id: "c".into(),
            from_tag: "a".into(),
            cseq: 1,
            arrived_before: Vec::new(),
        };
        lost.record(Observation::Lost { leg: FIRST, message }, tokio::time::Instant::now());
        let mut dropped = BTreeSet::new();
        for seed in 0..600 {
            let cell = cell_of(seed, &FAILOVER_ON);
            let cancelled = match cell.crossing {
                Crossing::CancelBehind => true,
                Crossing::None => false,
                _ => continue,
            };
            let call = wrap(seed, cell, System::default(), FuzzConfig::default())
                .build(&env)
                .expect("it builds");
            let second = call.actors.iter().find(|a| a.role == SECOND).expect("bob2");
            let answers = second
                .goals
                .iter()
                .filter(|g| matches!(g.step, GoalStep::Answer { .. } | GoalStep::Final(_)));
            for goal in answers {
                let drops = |s: &_| goal.until.as_ref().is_some_and(|past| past.holds(s));
                assert_eq!(lost.with_snapshot(drops), cancelled, "{seed}: {cell}");
                dropped.extend(cancelled.then(|| format!("{:?}", cell.outcome)));
            }
        }
        let answering = [
            Outcome::Answers,
            Outcome::AnswersReliably,
            Outcome::AnswersForked,
            Outcome::AnswersUnrung,
        ];
        assert_eq!(dropped, answering.map(|outcome| format!("{outcome:?}")).into());
        h.finish().await;
    }

    /// A run draws every value of every dimension, each refusal by what the
    /// system does with it.
    #[test]
    fn a_run_draws_every_value_and_the_refusals_it_states() {
        let drawn: Vec<Cell> = (0..4000).map(|seed| cell_of(seed, &FAILOVER_ON)).collect();
        let words = |cells: &[Cell]| -> BTreeSet<String> {
            let words = cells.iter().map(|c| Cell { refusal: 0, second_refusal: 0, ..*c });
            words
                .flat_map(|c| c.to_string().split(' ').map(str::to_owned).collect::<Vec<_>>())
                .collect()
        };
        assert_eq!(words(&drawn), words(&cells(&FAILOVER_ON)));
        for cell in drawn {
            let failed_over = cell.to_string().starts_with("1st=failover-");
            let kept = cell.to_string().starts_with("1st=kept-");
            assert!(!failed_over || FAILOVER_ON.contains(&cell.refusal), "{cell}");
            assert!(!kept || !FAILOVER_ON.contains(&cell.refusal), "{cell}");
        }
    }
}
