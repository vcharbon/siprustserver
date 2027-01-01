//! The sockets a leg's party holds beside its own (§12.2), as they came out
//! of the run, and what the figures ask of them all: where the party hears,
//! which socket a stream left from, and one tape over the sockets it hears
//! on. A stranger's socket is no party's: what reaches it, its party never
//! heard.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use media_harness::player::{HeardEvent, Tape};
use pivot_schema::media::OWN_SOCKET;
use rtp_trace::{MediaRecord, MediaTrace, Seen};

use super::director::LegRun;
use super::fold::Start;
use super::path::Rebound;
use super::plan::{LegPlan, Played};

/// A further socket of a leg's party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketRun {
    pub name: String,
    pub stranger: bool,
    pub local: SocketAddr,
    pub tape: Tape,
    pub heard_events: Vec<HeardEvent>,
    /// The public addresses its path moved it to.
    pub rebound: Vec<Rebound>,
}

/// Where a play began: the recording's instant its script's first packet was
/// due at, sent or not, its sequence number and its timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Begun {
    pub at_ms: u64,
    pub seq: u16,
    pub timestamp: u32,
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

/// A socket of a leg's run: its name, `None` for the leg's own, whether it is
/// a stranger's, and each public address it had.
pub(crate) struct Place<'r> {
    pub(crate) name: Option<&'r str>,
    stranger: bool,
    local: SocketAddr,
    rebound: &'r [Rebound],
}

impl Place<'_> {
    /// Each address it had, its first one first.
    pub(crate) fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        std::iter::once(self.local).chain(self.rebound.iter().map(|rebound| rebound.at))
    }
}

impl LegRun {
    /// The leg's sockets, its own first.
    pub(crate) fn places(&self) -> impl Iterator<Item = Place<'_>> {
        let own = Place { name: None, stranger: false, local: self.local, rebound: &self.rebound };
        std::iter::once(own).chain(self.further.iter().map(|s| Place {
            name: Some(&s.name),
            stranger: s.stranger,
            local: s.local,
            rebound: &s.rebound,
        }))
    }

    /// Each address its party hears at, with the name of its socket
    /// ([`OWN_SOCKET`] the leg's own); only
    /// those of the socket named `on` where one is.
    pub(crate) fn hears_at(&self, on: Option<&str>) -> Vec<(Option<&str>, SocketAddr)> {
        self.places()
            .filter(|place| {
                !place.stranger && on.is_none_or(|on| place.name.unwrap_or(OWN_SOCKET) == on)
            })
            .flat_map(|place| {
                let known_as = place.name.unwrap_or(OWN_SOCKET);
                place.addresses().map(|at| (Some(known_as), at)).collect::<Vec<_>>()
            })
            .collect()
    }

    /// Every other address that is its party's, the private ones its
    /// descriptions state behind a translator among them; no stranger's.
    pub(crate) fn further_addresses(&self) -> Vec<SocketAddr> {
        let own: Vec<Place<'_>> = self.places().filter(|place| !place.stranger).collect();
        let public = own.iter().flat_map(Place::addresses).filter(|at| *at != self.local);
        let private = self.plan.path.private();
        let stated = private.map(|ip| own.iter().map(move |p| SocketAddr::new(ip, p.local.port())));
        public.chain(stated.into_iter().flatten()).collect()
    }

    /// Its party's further sockets, no stranger's.
    fn parties(&self) -> impl Iterator<Item = &SocketRun> {
        self.further.iter().filter(|socket| !socket.stranger)
    }

    /// Every address bound for the leg, a stranger's included.
    pub(crate) fn bound_at(&self) -> Vec<SocketAddr> {
        self.places().flat_map(|place| place.addresses().collect::<Vec<_>>()).collect()
    }

    /// Each address of its party, and the recording's instant its
    /// translator left it, where it did.
    pub(crate) fn public(&self) -> Vec<(SocketAddr, Option<u64>)> {
        let of = |place: Place<'_>| {
            let left = place.rebound.iter().map(|rebound| Some(rebound.from_ms));
            place.addresses().zip(left.chain(std::iter::once(None))).collect::<Vec<_>>()
        };
        self.places().filter(|place| !place.stranger).flat_map(of).collect()
    }

    /// What its strangers sent.
    pub(crate) fn said_by_strangers<'t>(
        &'t self,
        trace: &'t MediaTrace,
    ) -> impl Iterator<Item = Seen> + 't {
        let strangers = self.further.iter().filter(|socket| socket.stranger);
        let from = |socket: &'t SocketRun| {
            trace.records().iter().filter(move |r| r.from == socket.local).map(|r| r.seen)
        };
        strangers.flat_map(from)
    }

    /// The RTP packets the system sent each stranger's socket it sent any.
    pub(crate) fn sent_strangers(&self, trace: &MediaTrace) -> BTreeMap<String, u64> {
        let strangers = self.further.iter().filter(|socket| socket.stranger);
        let taken = |socket: &SocketRun| {
            let to = |r: &&MediaRecord| r.to == socket.local && r.seen.rtp().is_some();
            u64::try_from(trace.records().iter().filter(to).count()).unwrap_or(u64::MAX)
        };
        let counted = strangers.map(|socket| (socket.name.clone(), taken(socket)));
        counted.filter(|(_, packets)| *packets > 0).collect()
    }

    /// The recording's instant the play of stream `index` was over at: where
    /// a later stream replaced it, or its leg's media ended.
    pub(crate) fn play_ended_ms(&self, index: usize) -> u64 {
        let replaced = self.starts.iter().find_map(|start| match start {
            Start::Played { replaced: Some(before), due_ms, waited_ms, .. } if *before == index => {
                Some(due_ms.saturating_add(*waited_ms))
            }
            _ => None,
        });
        replaced.map_or(self.ended_ms, |at_ms| at_ms.min(self.ended_ms))
    }

    /// The name of the socket stream `index` leaves from.
    pub(crate) fn socket_of(&self, index: usize) -> Option<&str> {
        self.plan.plays.iter().find(|played| played.index == index).and_then(Played::socket)
    }

    /// What its party heard on the sockets [`hears_at`](Self::hears_at)
    /// names for `on`, in the order it was read: one tape, every player of
    /// a cell counting from one instant.
    pub(crate) fn tape_on(&self, on: Option<&str>) -> Tape {
        let own = on.is_none_or(|on| on == OWN_SOCKET).then_some(&self.tape);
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

    /// The telephone events its party heard on the sockets
    /// [`hears_at`](Self::hears_at) names for `on`, in the order they came:
    /// every player of a cell counts from one instant. One whose packets
    /// reached several, its party moving meanwhile, is one event.
    pub(crate) fn events_heard(&self, on: Option<&str>) -> Vec<HeardEvent> {
        let own = on.is_none_or(|on| on == OWN_SOCKET).then_some(&self.heard_events);
        let parties = self.parties().filter(|s| on.is_none_or(|on| s.name == on));
        let sockets = own.into_iter().chain(parties.map(|socket| &socket.heard_events));
        let each = sockets.enumerate().flat_map(|(at, heard)| heard.iter().map(move |e| (at, *e)));
        let mut each: Vec<(usize, HeardEvent)> = each.collect();
        each.sort_by_key(|(_, event)| event.at);
        let mut heard: Vec<(usize, HeardEvent)> = Vec::new();
        for (at, event) in each {
            let same = |(on, one): &&mut (usize, HeardEvent)| {
                *on != at
                    && (one.ssrc, one.start, one.event) == (event.ssrc, event.start, event.event)
            };
            match heard.iter_mut().find(same) {
                Some((_, one)) => {
                    one.duration = one.duration.max(event.duration);
                    one.ended |= event.ended;
                }
                None => heard.push((at, event)),
            }
        }
        heard.into_iter().map(|(_, event)| event).collect()
    }
}
