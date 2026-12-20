//! The sockets a leg's party holds beside its own (§12.2), as they came out
//! of the run, and what the figures ask of them all: where the party hears,
//! which socket a stream left from, and one tape over the sockets it hears
//! on. A stranger's socket is no party's: what reaches it, its party never
//! heard.

use std::net::SocketAddr;

use media_harness::player::{HeardEvent, Tape};

use super::director::LegRun;
use super::plan::{LegPlan, Played};

/// A further socket of a leg's party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketRun {
    pub name: String,
    pub stranger: bool,
    pub local: SocketAddr,
    pub tape: Tape,
    pub heard_events: Vec<HeardEvent>,
}

/// Where a play began: the recording's instant, and the sequence number its
/// player was to send next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Begun {
    pub at_ms: u64,
    pub seq: u16,
}

impl LegPlan {
    /// Whether the leg's socket `name` is a stranger's.
    pub(crate) fn is_stranger(&self, name: Option<&str>) -> bool {
        let named = |socket: &&pivot_schema::media::LegSocket| Some(socket.name.as_str()) == name;
        self.sockets.iter().find(named).is_some_and(|socket| socket.stranger)
    }

    /// Whether `played` plays beside what the leg's other sockets play: by
    /// its own word, or as a stranger's.
    pub(crate) fn is_beside(&self, played: &Played) -> bool {
        played.beside() || self.is_stranger(played.socket())
    }
}

impl Played {
    /// The socket it leaves from; `None` for the leg's own.
    pub(crate) fn socket(&self) -> Option<&str> {
        self.stream.play.as_ref()?.socket.as_deref()
    }

    fn beside(&self) -> bool {
        self.stream.play.as_ref().is_some_and(|play| play.beside)
    }

    /// Whether it goes on in the numbering of an earlier stream.
    pub(crate) fn continues(&self) -> bool {
        self.stream.play.as_ref().is_some_and(|play| play.continues.is_some())
    }
}

impl LegRun {
    /// Each socket its party hears on, with its name, the leg's own first;
    /// only the one named `on` where one is.
    pub(crate) fn hears_at<'r>(
        &'r self,
        on: Option<&'r str>,
    ) -> impl Iterator<Item = (Option<&'r str>, SocketAddr)> + 'r {
        std::iter::once((None, self.local))
            .chain(self.parties().map(|s| (Some(s.name.as_str()), s.local)))
            .filter(move |(name, _)| on.is_none() || *name == on)
    }

    /// Its party's further sockets, no stranger's.
    fn parties(&self) -> impl Iterator<Item = &SocketRun> {
        self.further.iter().filter(|socket| !socket.stranger)
    }

    /// Every address bound for the leg, a stranger's included.
    pub(crate) fn bound_at(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        std::iter::once(self.local).chain(self.further.iter().map(|socket| socket.local))
    }

    /// The address stream `index` leaves from.
    pub(crate) fn leaves_from(&self, index: usize) -> SocketAddr {
        let socket =
            self.plan.plays.iter().find(|played| played.index == index).and_then(Played::socket);
        let named = self.further.iter().find(|further| Some(further.name.as_str()) == socket);
        named.map_or(self.local, |further| further.local)
    }

    /// What its party heard on the sockets [`hears_at`](Self::hears_at)
    /// names for `on`, in the order it was read: one tape, every player of
    /// a cell counting from one instant.
    pub(crate) fn tape_on(&self, on: Option<&str>) -> Tape {
        let own = on.is_none().then_some(&self.tape);
        let further = self.parties().filter(|s| on.is_none_or(|on| s.name == on)).map(|s| &s.tape);
        let mut merged = own.into_iter().chain(further).fold(Tape::default(), |mut all, tape| {
            all.packets.extend(tape.packets.iter().cloned());
            all.samples = all.samples.saturating_add(tape.samples);
            all.dropped = all.dropped.saturating_add(tape.dropped);
            all
        });
        merged.packets.sort_by_key(|packet| packet.at);
        merged
    }

    /// The telephone events its party heard, the own socket's first.
    pub(crate) fn events_heard(&self) -> Vec<HeardEvent> {
        let further = self.parties().flat_map(|socket| &socket.heard_events);
        self.heard_events.iter().chain(further).cloned().collect()
    }
}
