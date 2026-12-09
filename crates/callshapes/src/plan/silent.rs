//! The plan's silent parties: a caller withholding her ACK (RFC 3261
//! §13.3.1.4), a callee leaving the keepalive unanswered (§17.1.2.2).

use std::time::Duration;

use scenario_harness::actor::{ActorSpec, Barrier, LegPhase};
use scenario_harness::WaiverScope;
use sip_message::DelayedAutomatic;

use super::{ShapePlan, Teardown};

/// The wait a withheld ACK allows for the system under test's give-up: its
/// 64·T1 (32 s, RFC 3261 §13.3.1.4) twice over.
const GIVE_UP_CEILING: Duration = Duration::from_secs(64);

/// The wait a callee leaving the keepalive unanswered allows for the system
/// under test's give-up: the harness B2BUA's 30 s keepalive interval and its
/// 64·T1 Timer F (32 s), half as much again.
const KEEPALIVE_GIVE_UP_CEILING: Duration = Duration::from_secs(96);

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

    /// The teardown's silent party, `actors[0]` the caller and `winner` the
    /// answering callee: the caller withholds her ACK, or the callee leaves
    /// in-dialog OPTIONS unanswered. The call's wait ceiling is then the
    /// system's give-up, unless the caller's own BYE ends the call.
    pub(super) fn silence(&self, actors: &mut [ActorSpec], winner: &str) -> Option<Duration> {
        match self.teardown {
            Teardown::AckWithheld { bye } => {
                actors[0].delayed.push(DelayedAutomatic::establishing_ack_withheld());
                bye.is_none().then_some(GIVE_UP_CEILING)
            }
            Teardown::KeepaliveUnanswered => {
                for callee in actors.iter_mut().filter(|a| a.role == winner) {
                    callee.answers.options_unanswered = true;
                }
                Some(KEEPALIVE_GIVE_UP_CEILING)
            }
            _ => None,
        }
    }
}
