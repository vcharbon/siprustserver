//! A late copy: an endpoint sends one of its own messages again, byte for
//! byte, 1 s before or 1 s after the hold that keeps the peer's transaction
//! for it (RFC 3261 §17.1.1.2, §17.2.1; RFC 6026 §7.1, §7.2), and judges what
//! that copy draws over the [`JUDGED_FOR`] after it.
//!
//! - A callee's final to an INVITE, past its first send: a non-2xx before
//!   Timer D, a 2xx before Timer M, draws the ACK again; a non-2xx past
//!   Timer D finds its transaction gone and draws nothing. A 2xx is never
//!   copied past Timer M.
//! - A caller's INVITE, before Timer I past its ACK of a non-2xx final: its
//!   transaction absorbs it or repeats the final it sent (§17.2.1), and
//!   nothing else answers it; before Timer L past its first 2xx: its
//!   transaction absorbs it, and nothing answers it. Past those, it is a new
//!   request (§17.2.3, §8.2.2.2), never copied.
//! - A caller's ACK of a non-2xx final, before or after Timer I past its
//!   first send: nothing answers it.
//!
//! The copy holds the call's settle open from the endpoint's start until it is
//! judged, or until the call ends with nothing it could repeat.

use std::time::Duration;

use tokio::time::Instant;

use super::ledger::{ObligationKey, ObligationKind};
use super::pacing::Dwell;
use super::runner::ActorState;
use super::state::{LegPhase, Observation, ObservedState};
use crate::absorption::{Answer, Image, KeptView};
use crate::{Agent, StepError};

/// 64·T1 over UDP with T1 = 500 ms: Timer D, Timer L and Timer M (RFC 3261
/// §17.1.1.2; RFC 6026 §7.1, §7.2).
const SIXTY_FOUR_T1: Duration = Duration::from_secs(32);
/// Timer I over UDP: T4 = 5 s (RFC 3261 §17.2.1).
const TIMER_I: Duration = Duration::from_secs(5);
/// How far from its hold a copy goes.
const OFF_HOLD: Duration = Duration::from_secs(1);
/// How long past a copy its answer, or its silence, is judged.
pub const JUDGED_FOR: Duration = Duration::from_secs(2);
/// How often an endpoint owing a copy looks for what it copies.
const LOOK: Duration = Duration::from_secs(1);

/// Which side of its hold a copy goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Before,
    After,
}

/// The message an endpoint copies late, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LateCopy {
    /// Its first final to an INVITE.
    Final(Side),
    /// Its first INVITE, before its hold only.
    Invite,
    /// Its first ACK, of a non-2xx final.
    Ack(Side),
}

impl LateCopy {
    /// The copy's label in a draw: `<message>@hold∓1s`.
    pub fn label(self) -> String {
        let (what, side) = match self {
            LateCopy::Final(s) => ("final", s),
            LateCopy::Invite => ("invite", Side::Before),
            LateCopy::Ack(s) => ("ack", s),
        };
        format!("{what}@hold{}1s", if side == Side::Before { "-" } else { "+" })
    }

    fn side(self) -> Side {
        match self {
            LateCopy::Final(s) | LateCopy::Ack(s) => s,
            LateCopy::Invite => Side::Before,
        }
    }

    /// When the copy goes and what it repeats, from what `v` holds; `None`
    /// while that is not known yet. `Some(None)`: this call gives it nothing
    /// to repeat.
    fn plan(self, v: &KeptView) -> Option<Option<(Instant, Image, &'static str)>> {
        let at = |from: Instant, hold: Duration| match self.side() {
            Side::Before => from + hold - OFF_HOLD,
            Side::After => from + hold + OFF_HOLD,
        };
        Some(match self {
            LateCopy::Final(side) => {
                let (image, status) = v.final_out.clone()?;
                match (status < 300, side) {
                    (true, Side::After) => None,
                    (true, Side::Before) => Some((at(image.at, SIXTY_FOUR_T1), image, "Timer M")),
                    (false, _) => Some((at(image.at, SIXTY_FOUR_T1), image, "Timer D")),
                }
            }
            LateCopy::Invite => {
                let (final_at, answer) = v.final_in.clone()?;
                let image = v.invite.clone()?;
                if answer.status < 300 {
                    Some((at(final_at, SIXTY_FOUR_T1), image, "Timer L"))
                } else {
                    Some((at(v.ack.as_ref()?.at, TIMER_I), image, "Timer I"))
                }
            }
            LateCopy::Ack(_) => {
                let (_, answer) = v.final_in.as_ref()?;
                let image = v.ack.clone()?;
                (answer.status >= 300).then(|| (at(image.at, TIMER_I), image, "Timer I"))
            }
        })
    }

    /// What `v` counts that this copy, sent off `hold`, may draw: ACKs of a
    /// final, or answers to the INVITE, a repeat of its first final aside
    /// for an INVITE copied before Timer I.
    fn drawn(self, v: &KeptView, hold: &str) -> usize {
        let first = v.final_in.as_ref().map(|(_, a)| a);
        let repeat_owed =
            |a: &&Answer| self == LateCopy::Invite && hold == "Timer I" && Some(*a) == first;
        match self {
            LateCopy::Final(_) => v.acks_in as usize,
            LateCopy::Invite | LateCopy::Ack(_) => {
                v.invite_answers.iter().filter(|a| !repeat_owed(a)).count()
            }
        }
    }
}

/// Where one endpoint's late copy stands.
#[derive(Debug)]
enum Stage {
    Owed(LateCopy),
    Planned { copy: LateCopy, at: Instant, image: Image, hold: &'static str },
    Sent { copy: LateCopy, judge_at: Instant, before: usize, hold: &'static str },
}

/// One endpoint's late copy, if it owes one.
#[derive(Debug, Default)]
pub(super) struct Copies {
    stage: Option<Stage>,
}

/// The obligation key of an endpoint's late copy.
fn key(role: &'static str) -> ObligationKey {
    ObligationKey::new(role, ObligationKind::LateCopy, 0)
}

impl Copies {
    /// The late copy `agent` owes under `role`, whose obligation opens now on
    /// `obs`; its agent keeps what it copies from now on.
    pub(super) fn new(
        late: Option<LateCopy>,
        role: &'static str,
        obs: &ObservedState,
        agent: &Agent,
    ) -> Self {
        let Some(copy) = late else { return Self::default() };
        agent.keep_for_copy();
        let detail = format!("late copy {} awaiting its judgement", copy.label());
        obs.record(Observation::RequestSent { key: key(role), detail }, Instant::now());
        Self { stage: Some(Stage::Owed(copy)) }
    }
}

/// Close the endpoint's late copy.
fn close(st: &mut ActorState<'_>) {
    st.copies.stage = None;
    st.obs.record(Observation::ResponseObserved { key: key(st.role) }, Instant::now());
}

/// When the endpoint next acts on its late copy: its send, its judgement, or
/// its next look for what it copies. Each stated as a dwell, restated once
/// the leg ended. A call that ended with nothing to copy closes it at once.
pub(super) fn due(st: &mut ActorState<'_>) -> Option<Instant> {
    if let Some(Stage::Owed(copy)) = st.copies.stage {
        match copy.plan(&st.agent.kept()) {
            Some(Some((at, image, hold))) => {
                st.copies.stage = Some(Stage::Planned { copy, at, image, hold });
            }
            Some(None) => {
                close(st);
                return None;
            }
            None if ended(st) => {
                close(st);
                return None;
            }
            None => return Some(Instant::now() + LOOK),
        }
    }
    let (next, judged) = match st.copies.stage.as_ref()? {
        Stage::Owed(_) => return Some(Instant::now() + LOOK),
        Stage::Planned { at, .. } => (*at, *at + JUDGED_FOR),
        Stage::Sent { judge_at, .. } => (*judge_at, *judge_at),
    };
    st.obs.pacing.dwell_until(st.role, Dwell::LateCopy, judged);
    Some(next)
}

/// Whether the endpoint's leg ended, or the whole call where it never opened.
fn ended(st: &ActorState<'_>) -> bool {
    st.obs.with_snapshot(|s| s.leg(st.role).phase() == LegPhase::Terminated || s.all_terminated())
}

/// Send the copy once due, and judge it once its window passed.
pub(super) async fn fire(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let now = Instant::now();
    match st.copies.stage.take() {
        Some(Stage::Planned { copy, at, image, hold }) if at <= now => {
            let before = copy.drawn(&st.agent.kept(), hold);
            st.agent.send_copy(&image).await?;
            let judge_at = now + JUDGED_FOR;
            st.copies.stage = Some(Stage::Sent { copy, judge_at, before, hold });
            Ok(())
        }
        Some(Stage::Sent { copy, judge_at, before, hold }) if judge_at <= now => {
            let drawn = copy.drawn(&st.agent.kept(), hold) - before;
            close(st);
            judge(st.role, copy, hold, drawn)
        }
        other => {
            st.copies.stage = other;
            Ok(())
        }
    }
}

/// The verdict on `copy`, sent off `hold`, that drew `drawn` answers.
fn judge(role: &str, copy: LateCopy, hold: &str, drawn: usize) -> Result<(), StepError> {
    let owed = matches!(copy, LateCopy::Final(Side::Before));
    let who = role.to_string();
    let what = format!("{} ({hold})", copy.label());
    match (owed, drawn) {
        (true, 0) => Err(StepError::timeout(who, Some(JUDGED_FOR), format!("the ACK {what} owes"))),
        (false, n) if n > 0 => Err(StepError::UnexpectedKind {
            who,
            detail: format!("{n} answer(s) to {what}, which owes none"),
        }),
        _ => Ok(()),
    }
}
