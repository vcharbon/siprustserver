//! The teardown a plan compiles after its stages.

use scenario_harness::actor::{Barrier, Feed, Goal, GoalStep};
use scenario_harness::realcall::CallEnv;

use super::{
    silent, Build, ByeFeed, CancelAt, DwellKnob, Hangup, Script, ShapePlan, Stage, Transfer,
};

/// How the call ends. Terminal establishments take [`Teardown::None`]; every
/// other chain MUST hang up (the repo-wide "properly terminated" rule).
#[derive(Debug, Clone, Copy)]
pub enum Teardown {
    /// The caller BYEs once the final gate holds, after the dwell.
    CallerBye { after: DwellKnob, feed: ByeFeed },
    /// CROSSING BYE (C3/S3, RFC 3261 §15.1.2): the caller AND the winning callee
    /// both BYE on the final gate at the same instant, so each BYE is in flight
    /// when the peer's arrives. Each reactor 200s the inbound BYE while its own
    /// is outstanding; both legs terminate. The caller stamps the same
    /// checkpoint/phase feed as a plain `CallerBye`.
    CrossingBye { after: DwellKnob },
    /// The answering callee BYEs once the final gate holds, after the dwell.
    CalleeBye { after: DwellKnob },
    /// The caller CANCELs the [`Establishment::Held`](super::Establishment::Held) call at `at` (RFC 3261
    /// §9.1); an answer that crossed the CANCEL is ACKed and BYEd. Only early
    /// stages precede it.
    Cancel(CancelAt),
    /// The caller never ACKs the answer (RFC 3261 §13.3.1.4): the system under
    /// test re-sends its 2xx, gives up at 64·T1 and ends both dialogs with a
    /// BYE each party answers; with `bye`, the caller BYEs after that dwell
    /// instead, her 2xx still unacknowledged. Only early stages precede it.
    AckWithheld { bye: Option<DwellKnob> },
    /// The answering callee never answers an in-dialog OPTIONS: the system
    /// under test's keepalive times out (Timer F, RFC 3261 §17.1.2.2) and it
    /// ends the call with a BYE each party answers (§12.2.1.2). Only early
    /// stages precede it.
    KeepaliveUnanswered,
    /// The caller withholds the PRACK of the sole callee's reliable
    /// provisional: the callee's answer waits on it, and it rejects the INVITE
    /// `504` at 64·T1 (RFC 3262 §3); the caller's PRACK leaves at that final.
    /// No stage precedes it.
    PrackWithheld,
    /// The sole callee takes the caller's PRACK and never answers it: each
    /// asker's Timer F ends its own PRACK transaction alone (RFC 3261
    /// §17.1.2.2), and the caller BYEs after the dwell. No stage precedes it.
    PrackUnanswered { after: DwellKnob },
    /// The transferor never answers the NOTIFYs of its REFER's subscription:
    /// each NOTIFY's Timer F ends the subscription alone (RFC 6665 §4.1.2.2),
    /// and the caller BYEs after the dwell: to the target she was merged with,
    /// or, the target declining, to the transferor whose dialog carries the
    /// call still. Only a transfer with no hang-up precedes it.
    NotifyUnanswered { after: DwellKnob },
    /// The party that answered the call's one re-INVITE BYEs right after its
    /// 2xx: the BYE reaches the system under test before the ACK to that 2xx,
    /// which the system still owes the answerer (RFC 3261 §13.3.1.4, §15).
    /// Only early stages and that re-INVITE precede it.
    ReinviteAnswererBye,
    /// No teardown goal — only legal for terminal establishments.
    None,
}

impl ShapePlan {
    /// Whether the transferor's hang-up before the target answers ends the
    /// call: the system under test then BYEs the caller.
    fn transferor_ends_call(&self) -> bool {
        let early = Some(Hangup::BeforeTargetAnswer);
        self.stages.iter().any(
            |st| matches!(st, Stage::Transfer(Transfer::Blind { hangup, .. }) if *hangup == early),
        )
    }

    /// The answer placed, or the CANCEL compiled with it, then the teardown's
    /// goals. A crossing BYE has the caller and the winning callee BYE on the
    /// same gate after the same dwell, so the two BYEs cross (RFC 3261
    /// §15.1.2), each reactor answering the peer's while its own is in flight.
    /// A caller's BYE must be what ended her dialog, unless the transferor's
    /// early hang-up ended the call. A CANCEL, a silent party's give-up and a
    /// terminal establishment (`validate` admits [`Teardown::None`] there only)
    /// add no goal.
    pub(super) fn compile_teardown(&self, env: &CallEnv<'_>, b: &mut Build) {
        if let Teardown::Cancel(at) = self.teardown {
            crate::held::compile_cancel(env, b, at);
        } else if let Teardown::PrackWithheld = self.teardown {
            silent::place_unpracked_answer(env, b);
        } else if let Teardown::PrackUnanswered { .. } = self.teardown {
            b.gate = silent::caller_rang();
            crate::held::place_answer(env, b);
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
                if !self.transferor_ends_call() {
                    b.phases.push(silent::caller_hung_up());
                }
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
            Teardown::PrackUnanswered { after } | Teardown::NotifyUnanswered { after } => {
                let bye = Goal::new(b.gate.clone(), GoalStep::Bye);
                b.caller_goals.push(bye.after(after.resolve(env)));
                b.phases.push(silent::caller_hung_up());
            }
            Teardown::AckWithheld { bye: Some(after) } => {
                let bye = Goal::new(silent::caller_answered(), GoalStep::Bye);
                b.caller_goals.push(bye.after(after.resolve(env)));
            }
            Teardown::ReinviteAnswererBye => {
                let by_caller = self
                    .stages
                    .iter()
                    .any(|st| matches!(st, Stage::Script(Script::Reinvite { .. })));
                let answerer = if by_caller { b.winner } else { "alice" };
                let gate = Barrier::pred("reinvite_answered", move |s| {
                    s.leg_received_method(answerer, "INVITE")
                });
                let bye = Goal::new(gate, GoalStep::Bye);
                if by_caller {
                    b.callee_mut(answerer).goals.push(bye);
                } else {
                    b.caller_goals.push(bye);
                }
            }
            Teardown::Cancel(_)
            | Teardown::AckWithheld { bye: None }
            | Teardown::KeepaliveUnanswered
            | Teardown::PrackWithheld => {}
            Teardown::None => {}
        }
    }
}
