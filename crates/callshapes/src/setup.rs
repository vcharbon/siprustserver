//! How a call sets up through a system that tries one destination, `bob`, or
//! a second one, `bob2`, once the first failed: what each rings with, on one
//! early dialog or two, how the first fails, how the last ends the call, and
//! how the system shows their provisionals to the caller ([`Cell`]). A cell is
//! a full, properly terminated call whose parties send nothing beside it
//! ([`Setup`]); its caller offers in her INVITE.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use scenario_harness::actor::{
    phase, ActorCall, ActorScenario, ActorSpec, Barrier, Branch, Disposition, Expect, ForkWinner,
    Goal, GoalStep, LegPhase, MediaState, Provisional, StateInner,
};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::{StepError, ANSWER_SDP};

use crate::binder::RouteBinder;
use crate::failover::{FIRST, SECOND};
use crate::generator::{quadruples, SHORT_TALK};
use crate::plan::{ByeFeed, DwellKnob, Establishment, Forks, ShapePlan, Teardown, TRANSIT};

/// The tags of the early dialogs of a destination that rings on two.
const FORKS: [&str; 2] = ["fk1", "fk2"];

/// How long a destination rings before its final.
const RINGS: Duration = TRANSIT.saturating_mul(6);

/// The final a destination refuses with, one the system fails over on.
pub const REFUSAL: u16 = 503;

/// How the system shows a destination's provisionals to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// As they come, a reliable one PRACKed by the caller (RFC 3262).
    Transparent,
    /// As a bare `180`, no destination being offered `100rel`.
    Unreliable,
    /// As a bare `180`, the system PRACKing each reliable one itself.
    PrackedHere,
    /// [`Mode::PrackedHere`] for a caller who offers no `100rel`.
    PrackedHereAlone,
}

/// One provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Said {
    /// A `180` with no description.
    Bare,
    /// A `183` with a description, which answers no offer (RFC 3261 §13.2.1).
    Previews,
    /// A reliable `180` with no description: the answer is in the 2xx.
    BareReliably,
    /// A reliable `183` whose description answers the offer (RFC 3262 §5).
    Answers,
}

/// The provisional of each early dialog of a destination, in the order sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rings {
    pub first: Option<Said>,
    /// Of a second early dialog; only behind a first.
    pub second: Option<Said>,
}

/// How a destination that does not answer fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fails {
    /// It refuses with [`REFUSAL`].
    Refuses,
    /// It rings and the system's own deadline ends it.
    NoAnswer,
    /// Nothing comes back from it, not even a `100`.
    Dead,
}

/// How the last destination tried ends the call's setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ends {
    /// Its first early dialog answers, or it does unrung.
    Answers,
    /// Its second early dialog answers.
    LaterAnswers,
    /// [`Ends::Answers`], the 2xx repeating no description the dialog gave.
    AnswersBare,
    /// [`Ends::LaterAnswers`], likewise.
    LaterAnswersBare,
    Fails(Fails),
}

/// One call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cell {
    pub mode: Mode,
    /// What the first of two destinations rings with, and how it fails;
    /// `None` where the call has one destination.
    pub failed: Option<(Rings, Fails)>,
    /// What the last destination rings with.
    pub rings: Rings,
    pub ends: Ends,
}

const MODES: [Mode; 4] =
    [Mode::Transparent, Mode::Unreliable, Mode::PrackedHere, Mode::PrackedHereAlone];
const SAID: [Option<Said>; 5] =
    [None, Some(Said::Bare), Some(Said::Previews), Some(Said::BareReliably), Some(Said::Answers)];
const FAILS: [Fails; 3] = [Fails::Refuses, Fails::NoAnswer, Fails::Dead];
const ENDS: [Ends; 7] = [
    Ends::Answers,
    Ends::LaterAnswers,
    Ends::AnswersBare,
    Ends::LaterAnswersBare,
    Ends::Fails(Fails::Refuses),
    Ends::Fails(Fails::NoAnswer),
    Ends::Fails(Fails::Dead),
];

impl Said {
    fn reliable(self) -> bool {
        matches!(self, Said::BareReliably | Said::Answers)
    }
}

impl Rings {
    fn all(self) -> impl Iterator<Item = Said> {
        self.first.into_iter().chain(self.second)
    }

    fn reliable(self) -> bool {
        self.all().any(Said::reliable)
    }
}

impl Cell {
    /// Whether the caller offers `100rel`.
    fn offers_100rel(&self) -> bool {
        self.mode != Mode::PrackedHereAlone
    }

    /// Whether the last destination answers.
    pub fn answered(&self) -> bool {
        !matches!(self.ends, Ends::Fails(_))
    }

    /// Whether a destination of the call sends nothing back: its INVITE goes
    /// on to Timer B (RFC 3261 §17.1.1.2), as no CANCEL may follow it (§9.1).
    pub fn holds_a_dead_one(&self) -> bool {
        self.ends == Ends::Fails(Fails::Dead) || matches!(self.failed, Some((_, Fails::Dead)))
    }
}

/// Why no call is `cell`: `Err` states it.
pub fn compatible(cell: &Cell) -> Result<(), &'static str> {
    let failed = cell.failed.map(|(rings, _)| rings);
    for rings in failed.into_iter().chain([cell.rings]) {
        if rings.first.is_none() && rings.second.is_some() {
            return Err("one early dialog is the first one");
        }
        if cell.mode == Mode::Unreliable && rings.reliable() {
            return Err("no provisional is reliable where 100rel is not offered (RFC 3262 §3)");
        }
    }
    let last = match cell.ends {
        Ends::Fails(fails) => Some((cell.rings, fails)),
        _ => None,
    };
    for (rings, fails) in cell.failed.into_iter().chain(last) {
        match (fails, rings.first) {
            (Fails::Dead, Some(_)) => {
                return Err("a destination nothing comes back from rings with nothing")
            }
            (Fails::NoAnswer, None) => {
                return Err("a system may wait minutes on a destination that took the call and \
                            never rang (RFC 3261 §16.6 step 11)")
            }
            _ => {}
        }
    }
    if matches!(cell.ends, Ends::LaterAnswers | Ends::LaterAnswersBare)
        && cell.rings.second.is_none()
    {
        return Err("no second early dialog is there to answer");
    }
    let answering = match cell.ends {
        Ends::AnswersBare => cell.rings.first,
        Ends::LaterAnswersBare => cell.rings.second,
        _ => return Ok(()),
    };
    if answering != Some(Said::Answers) {
        return Err("a 2xx states the answer no reliable provisional gave (RFC 3261 §13.2.1)");
    }
    Ok(())
}

/// Every [`compatible`] cell, listed once per process.
pub fn cells() -> &'static [Cell] {
    static CELLS: OnceLock<Vec<Cell>> = OnceLock::new();
    CELLS.get_or_init(|| {
        let rings = || {
            SAID.into_iter()
                .flat_map(|first| SAID.into_iter().map(move |second| Rings { first, second }))
        };
        let failed = || {
            let fails = |rings| FAILS.into_iter().map(move |fails| Some((rings, fails)));
            [None].into_iter().chain(rings().flat_map(fails))
        };
        let mut out = Vec::new();
        for mode in MODES {
            for failed in failed() {
                for rings in rings() {
                    let ends = ENDS.into_iter().map(|ends| Cell { mode, failed, rings, ends });
                    out.extend(ends.filter(|cell| compatible(cell).is_ok()));
                }
            }
        }
        out
    })
}

/// The fixed sample a default lane runs: cells that hold every four values
/// together some [`cells`] cell holds. Three are too few: what a second
/// destination's answer is shown as hangs on the mode, what the first rang
/// with, what the second rang with and how it answers.
pub fn sample() -> Vec<Cell> {
    quadruples(cells(), coordinates)
}

/// Each dimension's value as `(dimension, value index)`.
fn coordinates(cell: &Cell) -> [(usize, usize); 7] {
    let said = |v: Option<Said>| SAID.iter().position(|s| *s == v).expect("every value is listed");
    let fails = |v: Fails| FAILS.iter().position(|f| *f == v).expect("every value is listed") + 1;
    let (failed, how) = match cell.failed {
        Some((rings, how)) => (rings, fails(how)),
        None => (Rings { first: None, second: None }, 0),
    };
    let mode = MODES.iter().position(|m| *m == cell.mode).expect("every value is listed");
    let ends = ENDS.iter().position(|e| *e == cell.ends).expect("every value is listed");
    [
        (0, mode),
        (1, how),
        (2, said(failed.first)),
        (3, said(failed.second)),
        (4, said(cell.rings.first)),
        (5, said(cell.rings.second)),
        (6, ends),
    ]
}

/// The scenario of one [`Cell`].
pub struct Setup {
    pub id: ScenarioId,
    pub cell: Cell,
    pub binder: Arc<dyn RouteBinder>,
}

/// Where a destination says it takes its media: an address of its own (RFC
/// 5737), so a description names the destination it came from.
fn media(host: u8) -> MediaState {
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), 20_000);
    MediaState::answer(ANSWER_SDP).with_address(address).answering_where_stated()
}

/// `callee` rings with `rings`, then does `last`.
fn plays(callee: &mut ActorSpec, rings: Rings, last: Option<GoalStep>, dead: bool) {
    callee.disposition = if dead { Disposition::Mute } else { Disposition::Held };
    let forked = rings.second.is_some();
    let provisionals = rings.all().zip(FORKS).map(|(said, tag)| {
        let sdp = matches!(said, Said::Previews | Said::Answers);
        GoalStep::Provisional(Provisional {
            fork: forked.then_some(tag),
            status: if sdp { 183 } else { 180 },
            sdp,
            reliable: said.reliable(),
            prack_answer_after: Duration::ZERO,
        })
    });
    callee.goals = provisionals.map(|step| Goal::new(Barrier::None, step)).collect();
    callee.goals.extend(last.map(|step| Goal::new(Barrier::None, step).after(RINGS)));
}

impl Setup {
    /// The plan of the call as if its last destination answered.
    fn answered_plan(&self) -> ShapePlan {
        let establish = match self.cell.failed {
            Some(_) => Establishment::RerouteOnReject {
                reject: REFUSAL,
                winner_reliable: self.cell.offers_100rel(),
            },
            None => Establishment::Held { forks: Forks::Sole, reliable: self.cell.offers_100rel() },
        };
        ShapePlan {
            id: self.id,
            binder: self.binder.clone(),
            establish,
            stages: Vec::new(),
            teardown: Teardown::CallerBye {
                after: DwellKnob::Fixed(SHORT_TALK),
                feed: ByeFeed::NoFeed,
            },
            ringing_gate: false,
            stamp_connected: false,
        }
    }

    /// The last destination: its media, and its final if it sends one.
    fn last(&self, callee: &mut ActorSpec, host: u8) {
        let Cell { rings, ends, .. } = self.cell;
        let bare = matches!(ends, Ends::AnswersBare | Ends::LaterAnswersBare);
        callee.media = if bare { media(host).with_bare_final() } else { media(host) };
        let winner = |tag| rings.second.map(|_| ForkWinner::Tag(tag));
        let answer = |winner| Some(GoalStep::Answer { winner, loser_late_200: None });
        let last = match ends {
            Ends::Answers | Ends::AnswersBare => answer(winner(FORKS[0])),
            Ends::LaterAnswers | Ends::LaterAnswersBare => answer(winner(FORKS[1])),
            Ends::Fails(fails) => refusal(fails),
        };
        plays(callee, rings, last, ends == Ends::Fails(Fails::Dead));
    }
}

/// The final of a destination that `fails` so, if it sends one.
fn refusal(fails: Fails) -> Option<GoalStep> {
    (fails == Fails::Refuses).then_some(GoalStep::Reject { status: REFUSAL, retry_after: None })
}

impl ActorScenario for Setup {
    fn id(&self) -> ScenarioId {
        self.id
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        compatible(&self.cell).map_err(|why| StepError::UnexpectedKind {
            who: self.id.to_string(),
            detail: format!("{}: {why}", self.cell),
        })?;
        let mut call = self.answered_plan().build(env)?;
        for actor in &mut call.actors {
            match (actor.role, self.cell.failed) {
                (FIRST, Some((rings, fails))) => {
                    actor.media = media(11);
                    plays(actor, rings, refusal(fails), fails == Fails::Dead);
                }
                (FIRST, None) => self.last(actor, 11),
                (SECOND, _) => self.last(actor, 12),
                _ if self.cell.answered() => {}
                _ => actor.goals.truncate(1),
            }
        }
        if !self.cell.answered() {
            call.expect = Expect::one(Branch::REFUSED);
            let ended = |s: &StateInner| s.leg_at_least("alice", LegPhase::Terminated);
            call.plan = vec![phase("caller_ended", ended)];
        }
        Ok(call)
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Transparent => "transparent",
            Mode::Unreliable => "unreliable",
            Mode::PrackedHere => "pracked-here",
            Mode::PrackedHereAlone => "pracked-here-alone",
        })
    }
}

impl fmt::Display for Rings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = |said| match said {
            Said::Bare => "180",
            Said::Previews => "183+sdp",
            Said::BareReliably => "180rel",
            Said::Answers => "183rel+sdp",
        };
        match (self.first, self.second) {
            (None, _) => f.write_str("nothing"),
            (Some(one), None) => f.write_str(word(one)),
            (Some(one), Some(two)) => write!(f, "{}/{}", word(one), word(two)),
        }
    }
}

impl fmt::Display for Fails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Fails::Refuses => "refuses",
            Fails::NoAnswer => "no-answer",
            Fails::Dead => "dead",
        })
    }
}

impl fmt::Display for Cell {
    /// Every dimension's value, in one line: `mode=… 1st=… then=… last=…
    /// ends=…`, `1st` and `then` where the call has two destinations.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mode={} ", self.mode)?;
        if let Some((rings, fails)) = self.failed {
            write!(f, "1st={rings} then={fails} ")?;
        }
        write!(f, "last={} ends=", self.rings)?;
        match self.ends {
            Ends::Answers => f.write_str("answers"),
            Ends::LaterAnswers => f.write_str("later-answers"),
            Ends::AnswersBare => f.write_str("answers-bare"),
            Ends::LaterAnswersBare => f.write_str("later-answers-bare"),
            Ends::Fails(fails) => fails.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// The list's size per mode, by hand: with `r` ringings and `a` answers of
    /// a destination, `r` refusals, `r - 1` unanswered ringings and one dead
    /// destination make `2r` failures, so `(2r + 1)(a + 2r)` calls.
    #[test]
    fn the_list_holds_every_call_of_each_mode() {
        let of = |mode| cells().iter().filter(|c| c.mode == mode).count();
        let calls = |r: usize, a: usize| (2 * r + 1) * (a + 2 * r);
        assert_eq!(of(Mode::Transparent), calls(21, 46));
        assert_eq!(of(Mode::Unreliable), calls(7, 11));
        assert_eq!(of(Mode::PrackedHere), calls(21, 46));
        assert_eq!(of(Mode::PrackedHereAlone), calls(21, 46));
    }

    /// Every four values together a cell of the list holds, a sampled cell
    /// holds.
    #[test]
    fn the_sample_holds_every_four_values_of_the_list() {
        let four = |cells: &[Cell]| -> HashSet<[(usize, usize); 4]> {
            let of = |c: &Cell| {
                let co = coordinates(c);
                (0..co.len()).flat_map(move |i| {
                    (0..i).flat_map(move |j| {
                        (0..j).flat_map(move |k| (0..k).map(move |l| [co[i], co[j], co[k], co[l]]))
                    })
                })
            };
            cells.iter().flat_map(of).collect()
        };
        assert_eq!(four(&sample()), four(cells()));
    }
}
