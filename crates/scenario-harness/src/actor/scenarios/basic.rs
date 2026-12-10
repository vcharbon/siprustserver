//! The happy call, actor-declared.

use super::established;
use crate::actor::ending::Expect;
use crate::actor::endpoint::{CtxFeed, Disposition, Feed, MediaState};
use crate::actor::goals::{Barrier, Goal, GoalStep};
use crate::actor::spec::{ActorCall, ActorScenario};
use crate::actor::{phase, ActorSpec, SettleBarrier};
use crate::realcall::{CallEnv, ScenarioId};
use crate::{StepError, ANSWER_SDP, OFFER_SDP};

/// The happy call (INVITE, 180, 200, ACK, a short talk, BYE), actor-declared. Bob rings then
/// answers; alice talks for `talk_time`, then BYEs. The emergency variant `basic_call_em`
/// reuses this body (the marker rides the INVITE plan).
///
/// Downstream contract: phases `connected` → `bye_200`; checkpoints `time_to_200` /
/// `time_to_bye_200`; `mark_ringing` on the 180; anchors `LOAD_CALL_ANCHORS`.
pub struct BasicCall;

impl ActorScenario for BasicCall {
    fn id(&self) -> ScenarioId {
        "basic_call"
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let actors = vec![
            ActorSpec {
                role: "alice",
                agent: env.alice.clone(),
                disposition: Disposition::Caller,
                media: MediaState::offer(OFFER_SDP),
                goals: vec![
                    Goal::new(
                        Barrier::None,
                        GoalStep::Invite { callee: "bob", plan: Some(env.invite_plan(&["bob"])) },
                    ),
                    Goal::new(Barrier::pred("established", established), GoalStep::Bye)
                        .after(env.talk_time),
                ],
                invite_targets: vec![("bob", env.bob.clone())],
                via: None,
                feed: CtxFeed {
                    ringing_gate: true,
                    on_answer_rx: Feed::new(Some("time_to_200"), None),
                    on_bye_ok: Feed::new(Some("time_to_bye_200"), Some("bye_200")),
                    ..CtxFeed::default()
                },

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
            ActorSpec {
                role: "bob",
                agent: env.bob.clone(),
                disposition: Disposition::RingThenAnswer { ring: env.ring_delay },
                media: MediaState::answer(ANSWER_SDP),
                goals: vec![],
                invite_targets: vec![],
                via: None,
                feed: CtxFeed {
                    on_ack_rx: Feed::new(None, Some("connected")),
                    ..CtxFeed::default()
                },

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
        ];

        let plan = vec![phase("established", established)];

        Ok(ActorCall {
            actors,
            plan,
            settle: SettleBarrier::default_ceiling(),
            expect: Expect::answered(),

            waivers: Vec::new(),
            automatics: Default::default(),
            ceiling: None,
            delta_policy: None,
            reception_observer: None,
        })
    }
}
