//! The teardown a plan compiles after its stages.

use scenario_harness::actor::{Feed, Goal, GoalStep};
use scenario_harness::realcall::CallEnv;

use super::{silent, Build, ByeFeed, ShapePlan, Teardown};

impl ShapePlan {
    /// The answer placed, or the CANCEL compiled with it, then the teardown's
    /// goals. A crossing BYE has the caller and the winning callee BYE on the
    /// same gate after the same dwell, so the two BYEs cross (RFC 3261
    /// §15.1.2), each reactor answering the peer's while its own is in flight.
    /// A CANCEL, a silent party's give-up and a terminal establishment
    /// (`validate` admits [`Teardown::None`] there only) add no goal.
    pub(super) fn compile_teardown(&self, env: &CallEnv<'_>, b: &mut Build) {
        if let Teardown::Cancel(at) = self.teardown {
            crate::held::compile_cancel(env, b, at);
        } else {
            crate::held::place_answer(env, b);
        }
        match self.teardown {
            Teardown::CallerBye { after, feed } => {
                b.caller_goals
                    .push(Goal::new(b.gate.clone(), GoalStep::Bye).after(after.resolve(env)));
                b.caller_feed.on_bye_ok = match feed {
                    ByeFeed::CheckpointAndPhase => {
                        Feed::new(Some("time_to_bye_200"), Some("bye_200"))
                    }
                    ByeFeed::CheckpointOnly => Feed::new(Some("time_to_bye_200"), None),
                    ByeFeed::NoFeed => Feed::default(),
                };
            }
            Teardown::CrossingBye { after } => {
                let dwell = after.resolve(env);
                b.caller_goals.push(Goal::new(b.gate.clone(), GoalStep::Bye).after(dwell));
                b.caller_feed.on_bye_ok = Feed::new(Some("time_to_bye_200"), Some("bye_200"));
                let gate = b.gate.clone();
                b.callee_mut(b.winner).goals.push(Goal::new(gate, GoalStep::Bye).after(dwell));
            }
            Teardown::CalleeBye { after } => {
                let gate = b.gate.clone();
                b.callee_mut(b.winner)
                    .goals
                    .push(Goal::new(gate, GoalStep::Bye).after(after.resolve(env)));
            }
            Teardown::AckWithheld { bye: Some(after) } => {
                let bye = Goal::new(silent::caller_answered(), GoalStep::Bye);
                b.caller_goals.push(bye.after(after.resolve(env)));
            }
            Teardown::Cancel(_)
            | Teardown::AckWithheld { bye: None }
            | Teardown::KeepaliveUnanswered => {}
            Teardown::None => {}
        }
    }
}
