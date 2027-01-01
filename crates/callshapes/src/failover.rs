//! A call through a system that tries a second destination, `bob2`, when the
//! first, `bob`, fails: how `bob` fails, what he sent before, what crosses
//! the switch, how `bob2` ends the call and what the parties do once it is
//! answered ([`Cell`]). A cell is a full, properly terminated call on the
//! plan of [`Establishment::RerouteOnReject`] ([`Failover`]).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use scenario_harness::actor::{
    phase, ActorCall, ActorScenario, ActorSpec, Barrier, Branch, Disposition, Expect, ForkWinner,
    Goal, GoalStep, LegPhase, MediaState, Provisional, Reoffer, Stance, StateInner,
};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::{StepError, ANSWER_SDP};
use sip_message::generators::InDialogMethod;

use crate::binder::RouteBinder;
use crate::generator::SHORT_TALK;
use crate::held::cancel_lost;
use crate::plan::{
    answered, ByeFeed, DwellKnob, Establishment, Party, Script, ShapePlan, Stage, Teardown, TRANSIT,
};

/// The role of the destination tried first.
pub const FIRST: &str = "bob";
/// The role of the destination tried once the first failed.
pub const SECOND: &str = "bob2";

/// Where each destination says it takes its media: an address of its own (RFC
/// 5737), so a description names the destination it came from.
const FIRST_MEDIA: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)), 20_000);
const SECOND_MEDIA: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)), 20_000);

/// The early dialogs a forked first destination rings on.
const FORKS: &[&str] = &["fk1", "fk2"];

/// The shortest a destination rings before its final where an act of the
/// caller is timed against that final: each reaches the system half a
/// [`TRANSIT`] apart from the other.
const RINGS_AT_A_CROSSING: Duration = TRANSIT.saturating_mul(6);

/// How long the caller lets a second destination ring that never answers.
const PATIENCE: Duration = Duration::from_secs(1);

/// How the first destination fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fails {
    /// It refuses with a final the system fails over on.
    Refuses,
    /// It refuses with a final the system relays instead.
    Kept,
    /// It rings and never answers.
    NoAnswer,
    /// Nothing comes back from it, not even a `100`.
    Dead,
}

/// What the first destination sent above 100 before it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Before {
    Nothing,
    /// A `180`.
    Ringing,
    /// A `180` on each of two early dialogs.
    Forks,
    /// An unreliable `183` with a description, which answers no offer (RFC
    /// 3261 §13.2.1).
    EarlyMedia,
    /// A reliable `183` with the description that answers the caller's offer
    /// (RFC 3262 §5), PRACKed.
    Reliable,
}

/// What crosses the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Crossing {
    None,
    /// The caller's CANCEL, reaching the system before the first destination
    /// failed.
    CancelAhead,
    /// The caller's CANCEL, reaching it once the second destination is tried.
    CancelBehind,
    /// The caller's UPDATE on the first destination's early dialog, reaching
    /// the system before that destination failed.
    UpdateAhead,
    /// The same UPDATE, reaching it once the second destination is tried.
    UpdateBehind,
    /// A `180` of the first destination, crossing the system's CANCEL.
    LateRinging,
    /// The first destination's 2xx, crossing the system's CANCEL: the system
    /// may take it, or release it and go on (RFC 3261 §9.1, §13.2.2.4).
    LateAnswer,
}

/// How the second destination takes the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// It rings, then answers.
    Answers,
    /// It rings reliably, then answers (RFC 3262).
    AnswersReliably,
    /// It rings on two early dialogs, then the later answers.
    AnswersForked,
    /// It answers without ringing, so nothing of it reached the caller before
    /// its 2xx.
    AnswersUnrung,
    /// It rings, then refuses.
    Refuses,
    /// It rings until the caller gives up, or the system does
    /// ([`System::gives_up`]).
    Silent,
}

impl Outcome {
    /// Whether the second destination answers.
    fn answers(self) -> bool {
        !matches!(self, Outcome::Refuses | Outcome::Silent)
    }
}

/// What a party asks once the second destination answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Then {
    Nothing,
    Reinvite,
    Update,
    Hold,
}

/// One call: a value of each dimension, and the final each destination
/// refuses with where it does. Never one: a first destination that sends a
/// `100` and nothing more (a proxy waits 3 minutes on it, RFC 3261 §16.6), a
/// redirection or a challenge, a third destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cell {
    pub fails: Fails,
    pub before: Before,
    pub crossing: Crossing,
    pub outcome: Outcome,
    pub then: Then,
    /// Who asks it, and who hangs up.
    pub by: Party,
    pub refusal: u16,
    pub second_refusal: u16,
}

const FAILS: [Fails; 4] = [Fails::Refuses, Fails::Kept, Fails::NoAnswer, Fails::Dead];
const BEFORES: [Before; 5] =
    [Before::Nothing, Before::Ringing, Before::Forks, Before::EarlyMedia, Before::Reliable];
const CROSSINGS: [Crossing; 7] = [
    Crossing::None,
    Crossing::CancelAhead,
    Crossing::CancelBehind,
    Crossing::UpdateAhead,
    Crossing::UpdateBehind,
    Crossing::LateRinging,
    Crossing::LateAnswer,
];
pub const OUTCOMES: [Outcome; 6] = [
    Outcome::Answers,
    Outcome::AnswersReliably,
    Outcome::AnswersForked,
    Outcome::AnswersUnrung,
    Outcome::Refuses,
    Outcome::Silent,
];
const THENS: [Then; 4] = [Then::Nothing, Then::Reinvite, Then::Update, Then::Hold];

/// Why no call is `cell`, whatever its refusals: `Err` states it.
pub fn compatible(cell: &Cell) -> Result<(), &'static str> {
    let updates = matches!(cell.crossing, Crossing::UpdateAhead | Crossing::UpdateBehind);
    let late = matches!(cell.crossing, Crossing::LateRinging | Crossing::LateAnswer);
    let cancels = matches!(cell.crossing, Crossing::CancelAhead | Crossing::CancelBehind);
    let answers = cell.outcome.answers();
    if cell.fails == Fails::Dead && cell.before != Before::Nothing {
        return Err("a destination nothing comes back from sent nothing before");
    }
    if cell.fails == Fails::NoAnswer && cell.before == Before::Nothing {
        return Err(
            "a system may wait minutes on a destination that took the call and never rang \
                    (RFC 3261 §16.6 step 11)",
        );
    }
    if updates && cell.before != Before::Reliable {
        return Err("an early UPDATE needs the caller's offer answered (RFC 3311 §5.1)");
    }
    if late && cell.fails != Fails::NoAnswer {
        return Err("only a destination the system CANCELs sends a response across that CANCEL");
    }
    if cell.fails == Fails::Kept {
        let tried = cell.outcome != Outcome::Answers || cell.crossing == Crossing::CancelBehind;
        if tried || updates {
            return Err("the second destination is never tried, so what it does is moot");
        }
    }
    if cell.outcome == Outcome::Silent && (cancels || cell.crossing == Crossing::LateAnswer) {
        return Err("the caller gives up once, and only on a call nobody answered");
    }
    if cell.crossing == Crossing::CancelAhead && cell.outcome != Outcome::Answers {
        return Err("a call cancelled before the switch tries no second destination");
    }
    let settled = matches!(cell.crossing, Crossing::CancelAhead | Crossing::CancelBehind)
        || cell.crossing == Crossing::LateAnswer
        || cell.fails == Fails::Kept
        || updates
        || !answers;
    if settled && (cell.then, cell.by) != (Then::Nothing, Party::Caller) {
        return Err(
            "the call holds no dialog with the second destination for sure, or renegotiates \
                    before it",
        );
    }
    Ok(())
}

/// Every [`compatible`] cell, each refusal at the first of the finals it may
/// be: `failover_on`, those the system fails over on, for the first
/// destination, any of [`REFUSALS`] for the second. A cell needing a final no
/// one of them is left out.
pub fn cells(failover_on: &[u16]) -> Vec<Cell> {
    let mut out = Vec::new();
    for fails in FAILS {
        let Some(&refusal) = refusals(fails, failover_on).first() else { continue };
        for before in BEFORES {
            for crossing in CROSSINGS {
                for outcome in OUTCOMES {
                    for (then, by) in
                        THENS.into_iter().flat_map(|t| [(t, Party::Caller), (t, Party::Callee)])
                    {
                        let second_refusal = REFUSALS[0];
                        let cell = Cell {
                            fails,
                            before,
                            crossing,
                            outcome,
                            then,
                            by,
                            refusal,
                            second_refusal,
                        };
                        out.extend(compatible(&cell).is_ok().then_some(cell));
                    }
                }
            }
        }
    }
    out
}

/// The finals a destination refuses with: no redirection (RFC 3261 §8.1.3.4)
/// and no challenge (§22), which ask the caller to try again.
pub const REFUSALS: [u16; 11] = [403, 404, 408, 480, 486, 500, 502, 503, 504, 600, 603];

/// The refusals a system fails over on unless a run says otherwise: the
/// destination is out of reach or out of order. A user who is busy or
/// declines was reached, and a 6xx is final for every destination (RFC 3261
/// §21.6).
pub const FAILOVER_ON: [u16; 6] = [408, 480, 500, 502, 503, 504];

/// The finals a first destination that `fails` so may refuse with, on a system
/// that fails over on `failover_on`.
pub fn refusals(fails: Fails, failover_on: &[u16]) -> Vec<u16> {
    let kept = |status: &u16| !failover_on.contains(status);
    match fails {
        Fails::Refuses => failover_on.to_vec(),
        Fails::Kept => REFUSALS.into_iter().filter(kept).collect(),
        Fails::NoAnswer | Fails::Dead => REFUSALS.to_vec(),
    }
}

/// What the system under test does with a call, beside failing over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct System {
    /// It shows the caller a bare `180` for whatever a destination rings
    /// with, so she holds no early session and PRACKs nothing.
    pub masks: bool,
    /// It gives up a second destination that never answers, by a deadline of
    /// its own.
    pub gives_up: bool,
}

/// The scenario of one [`Cell`].
pub struct Failover {
    pub id: ScenarioId,
    pub cell: Cell,
    pub system: System,
    pub binder: Arc<dyn RouteBinder>,
}

impl Failover {
    /// Whether the system can be sent the cell's call, or why not.
    fn playable(&self) -> Result<(), &'static str> {
        let updates = matches!(self.cell.crossing, Crossing::UpdateAhead | Crossing::UpdateBehind);
        if updates && self.system.masks {
            return Err("an early UPDATE needs the caller's offer answered (RFC 3311 §5.1)");
        }
        compatible(&self.cell)
    }

    /// The plan of the call as if it met the second destination's answer.
    fn answered_plan(&self) -> ShapePlan {
        let script = match self.cell.then {
            Then::Nothing => None,
            Then::Reinvite => Some(Script::Reinvite { n: 1 }),
            Then::Update => Some(Script::UpdatePostConnect),
            Then::Hold => Some(Script::Hold { stance: Stance::SendOnly, by: Reoffer::Reinvite }),
        };
        let after = DwellKnob::Fixed(SHORT_TALK);
        let (stage, teardown): (fn(Script) -> Stage, _) = match self.cell.by {
            Party::Caller => (Stage::Script, Teardown::CallerBye { after, feed: ByeFeed::NoFeed }),
            Party::Callee => (Stage::Callee, Teardown::CalleeBye { after }),
        };
        ShapePlan {
            id: self.id,
            binder: self.binder.clone(),
            establish: Establishment::RerouteOnReject {
                reject: self.cell.refusal,
                winner_reliable: self.cell.outcome == Outcome::AnswersReliably,
            },
            stages: script.map(stage).into_iter().collect(),
            teardown,
            ringing_gate: false,
            stamp_connected: false,
        }
    }

    /// `bob`: what he sends before he fails, then how he fails.
    fn first(&self, bob: &mut ActorSpec, ring: Duration) {
        let Cell { fails, before, crossing, refusal, .. } = self.cell;
        let provisional = |reliable| {
            GoalStep::Provisional(Provisional {
                fork: None,
                status: 183,
                sdp: true,
                reliable,
                prack_answer_after: Duration::ZERO,
            })
        };
        let rings = match before {
            Before::Nothing => None,
            Before::Ringing => Some(GoalStep::Ring { forks: &[], reliable: false }),
            Before::Forks => Some(GoalStep::Ring { forks: FORKS, reliable: false }),
            Before::EarlyMedia => Some(provisional(false)),
            Before::Reliable => Some(provisional(true)),
        };
        bob.disposition = match fails {
            Fails::Dead => Disposition::Mute,
            _ => Disposition::Held,
        };
        bob.media = MediaState::answer(ANSWER_SDP).with_address(FIRST_MEDIA);
        bob.goals = rings.into_iter().map(|step| Goal::new(Barrier::None, step)).collect();
        if matches!(fails, Fails::Refuses | Fails::Kept) {
            let guard = match crossing {
                Crossing::None => Barrier::None,
                _ => self.heard_first(),
            };
            let reject = GoalStep::Reject { status: refusal, retry_after: None };
            bob.goals.push(Goal::new(guard, reject).after(ring));
        }
        bob.answers.ring_on_cancel = (crossing == Crossing::LateRinging).then_some(180);
        bob.answers.answer_on_cancel = crossing == Crossing::LateAnswer;
    }

    /// `bob2`: his media, and how he takes the call. One who rings reliably
    /// answers a `ring` after his ringing, so his answer leaves apart from the
    /// PRACK's; one who does not ring does so too, so an act of the caller on
    /// the switch meets it. One she CANCELs across the switch rings on where a
    /// CANCEL was lost: a stateful proxy answers hers at once (RFC 3261
    /// §16.10), so his answer would reach her behind that final.
    fn second(&self, bob2: &mut ActorSpec, ring: Duration) {
        bob2.media = MediaState::answer(ANSWER_SDP).with_address(SECOND_MEDIA);
        let cancelled = self.cell.crossing == Crossing::CancelBehind;
        let rings = |reliable| Some(GoalStep::Ring { forks: &[], reliable });
        let answer = GoalStep::Answer { winner: None, loser_late_200: None };
        let forked = (
            GoalStep::Ring { forks: FORKS, reliable: false },
            GoalStep::Answer { winner: Some(ForkWinner::Tag(FORKS[1])), loser_late_200: None },
        );
        let (ringing, last) = match self.cell.outcome {
            Outcome::Answers if !cancelled => return,
            Outcome::Answers => (rings(false), answer),
            Outcome::AnswersReliably => (rings(true), answer),
            Outcome::AnswersForked => (Some(forked.0), forked.1),
            Outcome::AnswersUnrung => (None, answer),
            Outcome::Refuses => {
                let status = self.cell.second_refusal;
                (rings(false), GoalStep::Reject { status, retry_after: None })
            }
            Outcome::Silent => {
                bob2.disposition = Disposition::RingThenSilent;
                return;
            }
        };
        bob2.disposition = Disposition::Held;
        let ringing = ringing.map(|step| Goal::new(Barrier::None, step));
        let mut last = Goal::new(Barrier::None, last).after(ring);
        if cancelled {
            last = last.until(cancel_lost());
        }
        bob2.goals.splice(0..0, ringing.into_iter().chain([last]));
    }

    /// The caller heard what the first destination sent before it failed: a
    /// provisional, its ringing unless the network lost it, or, for a reliable
    /// one she is shown as such, the answer to her PRACK.
    fn heard_first(&self) -> Barrier {
        let (before, masks) = (self.cell.before, self.system.masks);
        let pracked = answered("pracked", "alice", "PRACK", 1);
        Barrier::pred("heard_first", move |s| {
            s.leg("alice").heard_provisional()
                && match before {
                    Before::Nothing => true,
                    Before::Reliable if !masks => pracked.holds(s),
                    _ => s.rang_or_ring_lost("alice"),
                }
        })
    }

    /// The instant the caller acts at to cross the switch, ahead of it or
    /// `behind` it: timed against a refusal's own instant, else while the
    /// first destination is tried, or once the second one is.
    fn at_the_switch(&self, behind: bool, ring: Duration) -> (Barrier, Duration) {
        let refuses = matches!(self.cell.fails, Fails::Refuses | Fails::Kept);
        match (refuses, behind) {
            (true, false) => (self.heard_first(), ring - TRANSIT / 2),
            (true, true) => (self.heard_first(), ring + TRANSIT / 2),
            (false, false) => (self.heard_first(), TRANSIT * 3),
            (false, true) => (second_tried(), TRANSIT / 2),
        }
    }

    /// What the caller sends across the switch, then on giving up, each at its
    /// instant.
    fn caller_acts(&self, ring: Duration) -> impl Iterator<Item = Goal> {
        let cancel = GoalStep::Cancel { stated: Vec::new() };
        let update = GoalStep::EarlyRequest { method: InDialogMethod::Update, fork: None };
        let over = |s: &StateInner| {
            s.leg_at_least("alice", LegPhase::Confirmed) || s.leg("alice").cancel_sent()
        };
        let still_early = |goal: Goal| goal.until(Barrier::pred("over", over));
        let crosses = |behind, step| {
            let (guard, after) = self.at_the_switch(behind, ring);
            Goal::new(guard, step).after(after)
        };
        let crossing = match self.cell.crossing {
            Crossing::CancelAhead => Some(crosses(false, cancel.clone())),
            Crossing::CancelBehind => Some(crosses(true, cancel.clone())),
            Crossing::UpdateAhead => Some(still_early(crosses(false, update))),
            Crossing::UpdateBehind => Some(still_early(crosses(true, update))),
            Crossing::None | Crossing::LateRinging | Crossing::LateAnswer => None,
        };
        let gives_up = (self.cell.outcome == Outcome::Silent && !self.system.gives_up)
            .then(|| Goal::new(second_tried(), cancel).after(PATIENCE));
        crossing.into_iter().chain(gives_up)
    }

    /// Whether the caller's dialog with the second destination is what the
    /// call holds once answered, nothing standing in its way.
    fn meets_the_second(&self) -> bool {
        let Cell { fails, crossing, outcome, .. } = self.cell;
        fails != Fails::Kept
            && outcome.answers()
            && !matches!(
                crossing,
                Crossing::CancelAhead | Crossing::CancelBehind | Crossing::LateAnswer
            )
    }

    /// The endings the call may reach. A system that takes the first
    /// destination's late answer connects a call whose second destination
    /// would refuse it.
    fn expect(&self) -> Expect {
        const EITHER: &[Branch] = &[Branch::REFUSED, Branch::ANSWERED];
        let Cell { fails, crossing, outcome, .. } = self.cell;
        match (crossing, outcome) {
            (Crossing::CancelAhead | Crossing::CancelBehind, _) => Expect::of(CANCELLED),
            (Crossing::LateAnswer, Outcome::Refuses) => Expect::of(EITHER),
            _ if fails == Fails::Kept => Expect::one(Branch::REFUSED),
            (_, Outcome::Refuses | Outcome::Silent) => Expect::one(Branch::REFUSED),
            _ => Expect::answered(),
        }
    }
}

/// The endings of a call whose caller CANCELs it: any refusal, which the
/// CANCEL or a destination gave, or an answer the CANCEL raced.
pub const CANCELLED: &[Branch] =
    &[Branch::REFUSED, Branch::ANSWERED_DESPITE_CANCEL, Branch::ANSWERED_BEFORE_CANCEL];

/// The second destination took its INVITE.
fn second_tried() -> Barrier {
    Barrier::pred("second_tried", |s: &StateInner| s.leg_at_least(SECOND, LegPhase::Early))
}

impl ActorScenario for Failover {
    fn id(&self) -> ScenarioId {
        self.id
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        self.playable().map_err(|why| StepError::UnexpectedKind {
            who: self.id.to_string(),
            detail: format!("{}: {why}", self.cell),
        })?;
        let mut call = self.answered_plan().build(env)?;
        let ring = env.ring_delay.max(RINGS_AT_A_CROSSING);
        for actor in &mut call.actors {
            match actor.role {
                FIRST => self.first(actor, ring),
                SECOND => self.second(actor, ring),
                _ => self.caller(actor, ring),
            }
        }
        call.expect = self.expect();
        if !self.meets_the_second() {
            let ended = |s: &StateInner| s.leg_at_least("alice", LegPhase::Terminated);
            call.plan = vec![phase("caller_ended", ended)];
        }
        Ok(call)
    }
}

impl Failover {
    /// The caller: her INVITE, what she sends across the switch, then what the
    /// plan has her do on the second destination's answer, or, where another
    /// ending may come first, a BYE on whichever answer she got.
    fn caller(&self, alice: &mut ActorSpec, ring: Duration) {
        let mut goals = std::mem::take(&mut alice.goals).into_iter();
        alice.goals.extend(goals.next().map(|mut invite| {
            if let (Before::Reliable, GoalStep::Invite { plan: Some(plan), .. }) =
                (self.cell.before, &mut invite.step)
            {
                *plan = plan.clone().with_supported_100rel();
            }
            invite
        }));
        alice.goals.extend(self.caller_acts(ring));
        if self.meets_the_second() {
            alice.goals.extend(goals);
        } else {
            let answered = |s: &StateInner| s.leg_at_least("alice", LegPhase::Confirmed);
            let bye = Goal::new(Barrier::pred("answered", answered), GoalStep::ByeIfConfirmed);
            alice.goals.push(bye.after(SHORT_TALK));
        }
    }
}

impl fmt::Display for Cell {
    /// Every dimension's value, in one line: `1st=… before=… cross=… 2nd=…
    /// then=… by=…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fails = match self.fails {
            Fails::Refuses => format!("failover-{}", self.refusal),
            Fails::Kept => format!("kept-{}", self.refusal),
            Fails::NoAnswer => "no-answer".into(),
            Fails::Dead => "dead".into(),
        };
        let before = match self.before {
            Before::Nothing => "nothing",
            Before::Ringing => "ringing",
            Before::Forks => "two-forks",
            Before::EarlyMedia => "early-media",
            Before::Reliable => "reliable",
        };
        let crossing = match self.crossing {
            Crossing::None => "none",
            Crossing::CancelAhead => "cancel-ahead",
            Crossing::CancelBehind => "cancel-behind",
            Crossing::UpdateAhead => "update-ahead",
            Crossing::UpdateBehind => "update-behind",
            Crossing::LateRinging => "late-ringing",
            Crossing::LateAnswer => "late-answer",
        };
        let outcome = match self.outcome {
            Outcome::Answers => "answers".into(),
            Outcome::AnswersReliably => "answers-reliably".into(),
            Outcome::AnswersForked => "answers-forked".into(),
            Outcome::AnswersUnrung => "answers-unrung".into(),
            Outcome::Refuses => format!("refuses-{}", self.second_refusal),
            Outcome::Silent => "silent".into(),
        };
        let then = match self.then {
            Then::Nothing => "bye",
            Then::Reinvite => "reinvite",
            Then::Update => "update",
            Then::Hold => "hold",
        };
        let by = match self.by {
            Party::Caller => "caller",
            Party::Callee => "callee",
        };
        write!(f, "1st={fails} before={before} cross={crossing} 2nd={outcome} then={then} by={by}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table holds every value of every dimension, a kept refusal only
    /// where some refusal is kept, a failing one only where some fails over.
    #[test]
    fn the_table_follows_the_refusals_failed_over() {
        let all = cells(&FAILOVER_ON);
        assert!(BEFORES.iter().all(|v| all.iter().any(|c| c.before == *v)));
        assert!(CROSSINGS.iter().all(|v| all.iter().any(|c| c.crossing == *v)));
        assert!(OUTCOMES.iter().all(|v| all.iter().any(|c| c.outcome == *v)));
        assert!(THENS.iter().all(|v| all.iter().any(|c| c.then == *v)));
        let fails = |on: &[u16]| {
            let all = cells(on);
            FAILS.map(|fails| all.iter().any(|c| c.fails == fails))
        };
        assert_eq!(fails(&FAILOVER_ON), [true, true, true, true]);
        assert_eq!(fails(&REFUSALS), [true, false, true, true]);
        assert_eq!(fails(&[]), [false, true, true, true]);
    }
}
