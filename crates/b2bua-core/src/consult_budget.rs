//! What a `/call/failure` consult off the call's turn may take (ADR-0022 X1).
//! A caller not yet answered waits behind her 100 (RFC 3261 §17.1.1.2), so the
//! time her call lost to the decision engine and the limiter is bounded once
//! per call: the initial turn charges the call what its setup budget used, each
//! failure chain the time it ran, and a consult gets what is left of the
//! deadline, never under [`FLOOR`]. Ringing and the wait for a first response
//! are charged to nothing. A caller already answered waits for nothing: a
//! consult on her call has the whole deadline.
//!
//! The charge is a duration on the call's record, never an instant, so a node
//! that takes the call over reads what is left. A consult lost with its node
//! charged nothing: the one sent again gets what its predecessor was given.

use std::time::Duration;

use call::{millis_u64, Call};

use crate::limiter::ADMIT_SLACK;

/// The least a failure consult gets, however much the call has spent.
pub const FLOOR: Duration = Duration::from_millis(200);

/// The `/call/failure` consults one failover chain may send: the first, and
/// one per limiter refusal it re-consults on.
pub const FAILURE_CHAIN: u32 = crate::decision::MAX_LIMITER_FAILOVER + 1;

/// The payload key a `/call/failure` fold states the time its chain ran under,
/// in ms on the node that ran it. A chain of an answered call states none.
pub const CONSULT_SPENT: &str = "consult_spent_ms";

/// The budget of one failure chain, read off its call as the chain is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsultBudget {
    /// The decision engine's deadline.
    deadline: Duration,
    /// What the call has spent of it; `None` once its caller is answered.
    spent: Option<Duration>,
}

impl ConsultBudget {
    /// The budget `call` leaves a chain under the decision `deadline`.
    pub fn of(call: &Call, deadline: Duration) -> Self {
        let spent = (!call::helpers::caller_answered(call))
            .then(|| Duration::from_millis(call.consult_spent_ms));
        Self { deadline, spent }
    }

    /// The bound of a consult the chain sends `running` after its start.
    pub fn consult(&self, running: Duration) -> Duration {
        self.spent.map_or(self.deadline, |spent| {
            self.deadline.saturating_sub(spent).saturating_sub(running).max(FLOOR)
        })
    }

    /// The longest the chain runs, each route it is answered admitted under
    /// `admit` (bounded just past it): what its answer deadline is armed on.
    pub fn chain(&self, admit: Duration) -> Duration {
        let admit = admit.saturating_add(ADMIT_SLACK);
        match self.spent {
            Some(spent) => {
                let floors = FLOOR.saturating_add(admit).saturating_mul(FAILURE_CHAIN);
                self.deadline.saturating_sub(spent).saturating_add(floors)
            }
            None => self.deadline.saturating_add(admit).saturating_mul(FAILURE_CHAIN),
        }
    }

    /// What a chain that ran for `running` states under [`CONSULT_SPENT`].
    pub fn spent_ms(&self, running: Duration) -> Option<u64> {
        self.spent.map(|_| millis_u64(running))
    }
}

/// Charge `call` the `spent_ms` its consults took.
pub fn charge(call: &mut Call, spent_ms: u64) {
    call.consult_spent_ms = call.consult_spent_ms.saturating_add(spent_ms);
}

/// Charge `call` its whole budget: the answer to its consult is lost.
pub fn exhaust(call: &mut Call) {
    call.consult_spent_ms = u64::MAX;
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEADLINE: Duration = Duration::from_secs(5);
    const ADMIT: Duration = Duration::from_millis(150);

    const fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn call() -> Call {
        let invite = crate::test_call::invite("consult-budget");
        let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
        let mut ids = sip_ids::TurnIds::fixed(1);
        let src = crate::test_call::src();
        crate::initial_invite::build_initial_call(&invite, src, &config, &mut ids, 0)
    }

    #[test]
    fn a_consult_gets_what_the_call_and_its_chain_left() {
        let mut call = call();
        assert_eq!(ConsultBudget::of(&call, DEADLINE).consult(Duration::ZERO), ms(5_000));
        charge(&mut call, 1_000);
        charge(&mut call, 500);
        let budget = ConsultBudget::of(&call, DEADLINE);
        assert_eq!(budget.consult(Duration::ZERO), ms(3_500));
        assert_eq!(budget.consult(ms(3_000)), ms(500));
        assert_eq!(budget.consult(ms(3_400)), ms(200), "the floor");
    }

    #[test]
    fn a_lost_answer_leaves_the_floor() {
        let mut call = call();
        exhaust(&mut call);
        charge(&mut call, 1_000);
        let budget = ConsultBudget::of(&call, DEADLINE);
        assert_eq!(budget.consult(Duration::ZERO), ms(200));
        assert_eq!(budget.chain(ADMIT), ms(2_700), "six floors and their admits");
    }

    /// Six consults, each admitted up to 100 ms past its 150 ms.
    #[test]
    fn a_chain_is_what_is_left_and_a_floor_and_an_admit_per_consult() {
        let mut call = call();
        charge(&mut call, 1_000);
        assert_eq!(ConsultBudget::of(&call, DEADLINE).chain(ADMIT), ms(6_700));
    }

    #[test]
    fn an_answered_call_s_chain_has_the_whole_deadline_per_consult_and_states_nothing() {
        let mut call = call();
        exhaust(&mut call);
        let unanswered = ConsultBudget::of(&call, DEADLINE);
        assert_eq!(unanswered.spent_ms(ms(700)), Some(700));
        let answered = ConsultBudget { spent: None, ..unanswered };
        assert_eq!(answered.consult(ms(30_000)), ms(5_000));
        assert_eq!(answered.chain(ADMIT), ms(31_500));
        assert_eq!(answered.spent_ms(ms(700)), None);
    }
}
