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
//! judged, or until the call ends with nothing it could repeat: unsent.

use std::time::Duration;

use tokio::time::Instant;

use super::{close, ended, unsent, End, Next, LATE_COPY};
use crate::absorption::{Answer, Image, KeptView};
use crate::actor::runner::ActorState;
use crate::rfc_timers::{SIXTY_FOUR_T1, T4 as TIMER_I};
use crate::StepError;

/// How far from its hold a copy goes.
const OFF_HOLD: Duration = Duration::from_secs(1);
/// How long past a copy its answer, or its silence, is judged.
const JUDGED_FOR: Duration = Duration::from_secs(2);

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
pub(super) enum Stage {
    Owed(LateCopy),
    Planned { copy: LateCopy, at: Instant, image: Image, hold: &'static str },
    Sent { copy: LateCopy, judge_at: Instant, before: usize, hold: &'static str },
}

/// When the endpoint next acts on its late copy: its send, then its
/// judgement, planned as soon as what it copies is known; until then, at
/// the end of its leg. A call that ended with nothing to copy leaves it
/// unsent.
pub(super) fn due(st: &mut ActorState<'_>) -> Option<Next> {
    if let Some(Stage::Owed(copy)) = st.side.copy {
        match copy.plan(&st.agent.kept()) {
            Some(Some((at, image, hold))) => {
                st.side.copy = Some(Stage::Planned { copy, at, image, hold });
            }
            Some(None) => return gone(st, copy),
            None if ended(st, End::Leg) => return gone(st, copy),
            None => return Some(Next::End(End::Leg)),
        }
    }
    match st.side.copy.as_ref()? {
        Stage::Owed(_) => None,
        Stage::Planned { at, .. } => Some(Next::At { at: *at, held: *at + JUDGED_FOR }),
        Stage::Sent { judge_at, .. } => Some(Next::At { at: *judge_at, held: *judge_at }),
    }
}

/// The call gave `copy` nothing to repeat.
fn gone(st: &mut ActorState<'_>, copy: LateCopy) -> Option<Next> {
    st.side.copy = None;
    unsent(st, LATE_COPY, &format!("late copy {}", copy.label()));
    None
}

/// Send the copy once due, and judge it once its window passed.
pub(super) async fn fire(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let now = Instant::now();
    match st.side.copy.take() {
        Some(Stage::Planned { copy, at, image, hold }) if at <= now => {
            let before = copy.drawn(&st.agent.kept(), hold);
            st.agent.send_copy(&image).await?;
            let judge_at = now + JUDGED_FOR;
            st.side.copy = Some(Stage::Sent { copy, judge_at, before, hold });
            Ok(())
        }
        Some(Stage::Sent { copy, judge_at, before, hold }) if judge_at <= now => {
            let drawn = copy.drawn(&st.agent.kept(), hold) - before;
            close(st, LATE_COPY);
            judge(st.role, copy, hold, drawn)
        }
        other => {
            st.side.copy = other;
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
