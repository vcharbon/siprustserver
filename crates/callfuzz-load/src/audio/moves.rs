//! A party's audio moved to another port of its host by a re-INVITE (RFC 3264
//! §8.3.1), as [`Dim::Move`] draws it, and what each party then says and must
//! hear. The move comes once everything else drawn on the call came to pass,
//! so that nothing timed from the answer falls due after it.
//!
//! - Accepted, the party talks from the new port, and what the other says must
//!   arrive there past [`SETTLES_MS`]. Its old port may talk on for a while,
//!   heard or not: the peer may still be delivering what it sent before.
//! - Where the gap between a call's changes is short, an accepted one is the
//!   first of a row: the party moves back and to again, or holds the call and
//!   resumes it, each once the one before completed. What the other party says
//!   must arrive where the last one has it.
//! - Refused, the session is as it was (RFC 3261 §14.1): the party talks on
//!   where it was, and what the other says must arrive there.

use std::net::SocketAddr;
use std::time::Duration;

use callfuzz::{Gap, Refusal, Requester, Rng};
use callshapes::plan::{Script, Stage};
use pivot_schema::media::{Expect, Hears, LegSocket, MediaStream, StreamPlay, OWN_SOCKET};
use scenario_harness::actor::{Reoffer, Stance};

use super::drawn::{Drawn, Said};
use super::section::{stream, CALLEE, CALLER, LEG_SSRCS, TALK_MS};
use super::steps::{KEPT, MOVED, MOVES};

/// The name of the socket a party moves to.
pub(super) const MOVED_TO: &str = "moved";

/// The roles, for [`CallEnv::media`](scenario_harness::realcall::CallEnv::media),
/// that name where the caller, then the callee, moves its media to.
pub const MOVED_ROLES: [&str; 2] = ["alice-moved", "bob-moved"];

/// How long after a move's answer what the other party says may still arrive
/// on the port before it.
const SETTLES_MS: u64 = 200;

/// The source a party changes to as it moves, from its leg's base.
const MOVED_SSRC: u32 = 92;

/// The final a party refuses a move with (RFC 3261 §14.2).
const NOT_ACCEPTABLE: u16 = 488;

/// A move drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Move {
    /// The party that moves: the caller, or the callee.
    pub(super) party: usize,
    /// Its session is held, then resumed by the move.
    held: bool,
    /// Its peer refuses it: never one that would resume a held session, which
    /// a refusal leaves held.
    refused: bool,
    /// It talks from the new port under a source of its own.
    another: bool,
    /// How long its old port talks on beside the new one.
    old_goes_on_ms: Option<u64>,
    /// What it does of the session after it.
    then: [Option<Act>; MOVES.len() - 1],
}

/// A change of the session after a move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    /// The party moves to the other of its two ports.
    Again,
    /// It holds the call as this, by this, then resumes it the same way.
    Hold(Stance, Reoffer),
}

impl Act {
    fn drawn(rng: &mut Rng) -> Self {
        let stance = *rng.pick(&[Stance::SendOnly, Stance::Inactive]);
        let by = *rng.pick(&[Reoffer::Reinvite, Reoffer::Reinvite, Reoffer::Update]);
        if rng.chance(60) {
            Act::Again
        } else {
            Act::Hold(stance, by)
        }
    }

    fn text(self) -> String {
        match self {
            Act::Again => "then moves again".into(),
            Act::Hold(stance, by) => format!("then holds {stance:?} by {by:?}").to_lowercase(),
        }
    }
}

impl Move {
    pub(super) fn drawn(rng: &mut Rng) -> Self {
        let party = rng.below(2) as usize;
        let (held, refused) = (rng.chance(25), rng.chance(25));
        let refused = refused && !held;
        let old_goes_on_ms = rng.chance(30).then(|| *rng.pick(&[100, 1000, 3000]));
        let another = rng.chance(40) || old_goes_on_ms.is_some();
        Self { party, held, refused, another, old_goes_on_ms, then: Default::default() }
    }

    /// This, the first of a row where `gap` is short; not one refused, nor one
    /// whose old port talks on, which a party that comes back to it talks from.
    pub(super) fn in_a_row(mut self, gap: Gap, rng: &mut Rng) -> Self {
        let alone = self.refused || self.old_port_goes_on() || !gap.is_short();
        if !alone && rng.chance(80) {
            let more = 1 + rng.below(self.then.len() as u64) as usize;
            self.then.iter_mut().take(more).for_each(|act| *act = Some(Act::drawn(rng)));
        }
        self
    }

    /// How many times the party moves.
    fn moves(&self) -> usize {
        1 + self.then.iter().filter(|act| **act == Some(Act::Again)).count()
    }

    /// Whether the party comes back to a port it left.
    pub(super) fn comes_back(&self) -> bool {
        self.moves() > 1
    }

    /// Whether more follows it.
    pub(crate) fn opens_a_row(&self) -> bool {
        self.then[0].is_some()
    }

    /// Where the party that talks from `own` takes each move, `to` the first.
    pub(super) fn addresses(&self, own: SocketAddr, to: SocketAddr) -> Vec<SocketAddr> {
        [to, own].into_iter().cycle().take(self.moves()).collect()
    }

    pub(super) fn text(&self) -> String {
        let mut words = Vec::new();
        words.extend(self.held.then(|| "held first".to_owned()));
        words.extend(self.refused.then(|| "refused".to_owned()));
        words.push(if self.another { "new source" } else { "same source" }.to_owned());
        words.extend(self.old_goes_on_ms.map(|ms| format!("old port on {ms}ms")));
        words.extend(self.then.into_iter().flatten().map(Act::text));
        words.join(",")
    }

    /// The final the call's draw asks for, where the move is refused.
    pub(super) fn refusal(&self) -> Option<Refusal> {
        let requester = [Requester::Caller, Requester::Callee][self.party];
        self.refused.then_some((requester, "INVITE", NOT_ACCEPTABLE, None))
    }

    /// Whether the port it leaves may talk on.
    pub(super) fn old_port_goes_on(&self) -> bool {
        self.old_goes_on_ms.is_some()
    }

    /// The role that moves, and the one that names where to.
    pub(crate) fn roles(&self) -> [&'static str; 2] {
        [[CALLER, CALLEE][self.party], MOVED_ROLES[self.party]]
    }

    /// The re-INVITE to `to`, sent once the call talked for `after`, then the row
    /// it opens, each move of it `gap` after the change before; `own` is where the
    /// party talked.
    pub(crate) fn stages(
        &self,
        [own, to]: [SocketAddr; 2],
        after: Duration,
        gap: Duration,
    ) -> Vec<Stage> {
        let refused = self.refused.then_some(NOT_ACCEPTABLE);
        let mut scripts = vec![Script::Move { to, after, held: self.held, refused }];
        let mut next = [own, to].into_iter().cycle();
        scripts.extend(self.then.into_iter().flatten().map(|act| match act {
            Act::Again => {
                let to = next.next().unwrap_or(own);
                Script::Move { to, after: gap, held: false, refused: None }
            }
            Act::Hold(stance, by) => Script::Hold { stance, by },
        }));
        let stage = [Stage::Script, Stage::Callee][self.party];
        scripts.into_iter().map(stage).collect()
    }

    /// How long the call goes on after it, its parties talking for `last_ms`
    /// past the last thing drawn.
    pub(super) fn lasts_ms(&self, last_ms: u64) -> u64 {
        (SETTLES_MS + last_ms).max(self.old_goes_on_ms.unwrap_or(0))
    }

    /// The socket the leg of `party` holds for it.
    pub(super) fn socket(&self, party: usize) -> Option<LegSocket> {
        (party == self.party).then(|| LegSocket { name: MOVED_TO.into(), stranger: false })
    }

    /// What the parties of `drawn` say once it is answered, each party's
    /// numbering going on in the last one it had.
    pub(super) fn streams(&self, drawn: &Drawn) -> Vec<MediaStream> {
        let (mover, other) = (self.party, 1 - self.party);
        let heard = |heard, on: Option<&str>| Some(Expect { heard, on: on.map(str::to_owned) });
        let goes_on = |expect| StreamPlay {
            continues: Some(Default::default()),
            expect,
            ..StreamPlay::default()
        };
        let mut streams = Vec::new();
        if let Some(ms) = self.old_goes_on_ms {
            let play = StreamPlay { beside: true, ..goes_on(heard(Hears::Any, None)) };
            streams.push(says(mover, last_of(drawn, mover), (MOVED, 0, ms), play));
        }
        let moved = StreamPlay {
            socket: Some(MOVED_TO.into()),
            beside: self.old_goes_on_ms.is_some(),
            continues: (!self.another).then(Default::default),
            ..StreamPlay::default()
        };
        let ssrc = if self.another { MOVED_SSRC } else { last_of(drawn, mover) };
        streams.push(says(mover, ssrc, (MOVED, 0, TALK_MS), moved));
        let sockets = [Some(MOVED_TO), None].into_iter().cycle();
        let mut last = (MOVED, MOVED_TO);
        for (step, socket) in MOVES.into_iter().zip(sockets).take(self.moves()).skip(1) {
            let play = StreamPlay { socket: socket.map(str::to_owned), ..goes_on(None) };
            streams.push(says(mover, ssrc, (step, 0, TALK_MS), play));
            last = (step, socket.unwrap_or(OWN_SOCKET));
        }
        for (step, on) in [last, (KEPT, OWN_SOCKET)] {
            let play = goes_on(heard(Hears::All, Some(on)));
            streams.push(says(other, last_of(drawn, other), (step, SETTLES_MS, TALK_MS), play));
        }
        streams
    }
}

/// The source of the last talk of `drawn`'s `party`, from its leg's base.
fn last_of(drawn: &Drawn, party: usize) -> u32 {
    let said: &Said = &drawn.parties[party];
    said.talks.last().map_or(0, |talk| talk.source)
}

fn says(party: usize, source: u32, when: (&str, u64, u64), play: StreamPlay) -> MediaStream {
    let base = party as u32 * LEG_SSRCS + 1;
    stream([CALLER, CALLEE][party], base + source, when, &[], play)
}
