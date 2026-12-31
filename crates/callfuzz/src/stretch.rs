//! A call made longer, or of more messages, and otherwise as it is
//! ([`Stretch`]).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use scenario_harness::actor::{originating_role, ActorCall, Goal, GoalStep, Provisional};
use sip_message::generators::InDialogMethod;

use crate::quiet::{bye_at, once_quiet};

/// The wait before each ringing repeated: apart enough that a network keeps
/// their order, near enough that a hundred last no longer than two seconds.
const RINGS_APART: Duration = Duration::from_millis(20);

/// What a call is drawn out by; the default leaves it as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stretch {
    /// The callee that rings answers no sooner than this after it rang.
    pub ring_ms: u64,
    /// The BYE goes no sooner than this after the act before it.
    pub talk_ms: u64,
    /// The callee rings this many times more before it answers, each a `180`
    /// of no reliability.
    pub rings: u32,
    /// The party that hangs up sends this many bodiless INFOs first, one after
    /// another.
    pub infos: u32,
}

impl Stretch {
    pub fn is_none(&self) -> bool {
        *self == Self::default()
    }

    /// Draw `call` out by this.
    pub fn apply(&self, call: &mut ActorCall) {
        let caller = originating_role(&call.actors);
        for actor in &mut call.actors {
            let ring = |goal: &Goal| matches!(goal.step, GoalStep::Ring { .. });
            if let Some(at) = actor.goals.iter().position(ring) {
                let answer = |goal: &&mut Goal| matches!(goal.step, GoalStep::Answer { .. });
                for goal in actor.goals.iter_mut().filter(answer) {
                    goal.delay = goal.delay.max(Duration::from_millis(self.ring_ms));
                }
                let again = std::iter::repeat_with(rings_again).take(self.rings as usize);
                actor.goals.splice(at + 1..at + 1, again);
            }
            if let Some(at) = bye_at(actor) {
                let bye = &mut actor.goals[at];
                bye.delay = bye.delay.max(Duration::from_millis(self.talk_ms));
                let infos = (0..self.infos).map(|_| once_quiet(caller, actor.role, info()));
                let infos: Vec<Goal> = infos.collect();
                actor.goals.splice(at..at, infos);
            }
        }
    }
}

/// The callee's ringing, once more.
fn rings_again() -> Goal {
    let ringing = Provisional {
        fork: None,
        status: 180,
        sdp: false,
        reliable: false,
        prack_answer_after: Duration::ZERO,
    };
    Goal::new(scenario_harness::actor::Barrier::None, GoalStep::Provisional(ringing))
        .after(RINGS_APART)
}

fn info() -> GoalStep {
    GoalStep::InDialog {
        method: InDialogMethod::Info,
        content_type: None,
        body: None,
        headers: Vec::new(),
    }
}

impl FromStr for Stretch {
    type Err = String;

    /// Reads `ring-ms=5000,talk-ms=3000,rings=4,infos=2`, each word where it
    /// is stated.
    fn from_str(text: &str) -> Result<Self, String> {
        let mut stretch = Self::default();
        for word in text.split(',') {
            let number =
                || word.split_once('=').and_then(|(name, n)| Some((name, n.parse().ok()?)));
            let (name, n): (&str, u32) =
                number().ok_or(format!("{word:?} is no <word>=<number>"))?;
            match name {
                "ring-ms" => stretch.ring_ms = n.into(),
                "talk-ms" => stretch.talk_ms = n.into(),
                "rings" => stretch.rings = n,
                "infos" => stretch.infos = n,
                _ => return Err(format!("{name:?} is none of ring-ms, talk-ms, rings, infos")),
            }
        }
        Ok(stretch)
    }
}

impl fmt::Display for Stretch {
    /// The words of [`FromStr`] that are not 0.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let words = [
            ("ring-ms", self.ring_ms),
            ("talk-ms", self.talk_ms),
            ("rings", self.rings.into()),
            ("infos", self.infos.into()),
        ];
        let stated = words.iter().filter(|(_, n)| *n > 0);
        let stated: Vec<String> = stated.map(|(name, n)| format!("{name}={n}")).collect();
        f.write_str(&stated.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stretch_reads_back_as_it_prints_and_a_wrong_word_is_refused() {
        for text in ["talk-ms=3200", "ring-ms=5000,talk-ms=3000,rings=4,infos=2"] {
            assert_eq!(text.parse::<Stretch>().unwrap().to_string(), text);
        }
        for wrong in ["", "talk-ms", "talk-ms=-1", "dance=2"] {
            assert!(wrong.parse::<Stretch>().is_err(), "{wrong:?}");
        }
    }
}
