//! The plan's caller withholding her ACK (RFC 3261 §13.3.1.4).

use std::time::Duration;

use scenario_harness::actor::{ActorSpec, Barrier, LegPhase};
use scenario_harness::WaiverScope;
use sip_message::DelayedAutomatic;

use super::{ShapePlan, Teardown};

/// The wait a withheld ACK allows for the system under test's give-up: its
/// 64·T1 (32 s, RFC 3261 §13.3.1.4) twice over.
const GIVE_UP_CEILING: Duration = Duration::from_secs(64);

/// The caller took the answer: the gate of her BYE, since the callee's leg,
/// never acknowledged, confirms only when the system gives up on her ACK.
pub(super) fn caller_answered() -> Barrier {
    Barrier::pred("caller_answered", |s| s.leg_at_least("alice", LegPhase::Confirmed))
}

impl ShapePlan {
    /// The audit waivers the plan's own non-compliant party needs: the caller
    /// withholding its ACK never ACKs the 2xx (RFC 3261 §13.2.2.4) on purpose.
    /// A lane that registers waivers itself registers these.
    pub fn waivers(&self) -> Vec<WaiverScope> {
        match self.teardown {
            Teardown::AckWithheld { .. } => vec![WaiverScope::rule(
                "no-ack-to-dialog-creating-2xx",
                "the caller withholds its ACK: the system's give-up is under test",
            )
            .on_party("alice")],
            _ => Vec::new(),
        }
    }

    /// `caller` withholds her ACK where the teardown says so; the call's wait
    /// ceiling is then the system's give-up when no BYE of hers ends it.
    pub(super) fn withhold_ack(&self, caller: &mut ActorSpec) -> Option<Duration> {
        let Teardown::AckWithheld { bye } = self.teardown else { return None };
        caller.delayed.push(DelayedAutomatic::establishing_ack_withheld());
        bye.is_none().then_some(GIVE_UP_CEILING)
    }
}
