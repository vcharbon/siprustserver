//! A media owner's state: the media state of its sessions and their ports'
//! endpoints. Its tasks, each port's ([`crate::port`]) and its own
//! ([`crate::owner_task`]), run on one thread and change it in steps none of
//! which awaits, so a datagram takes no lock. Each step for a session is
//! contained: one that panics ends that session, and the control task is
//! told.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use media_relay_core::{
    ExpectFarError, FarAddress, FarChange, MediaSessions, Notice, Place, PortPair, RelayConfig,
    Release, SessionId, SessionReport, Side, Verdict,
};
use sip_net::UdpEndpoint;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::contained::{contained, Panicked};
use crate::port::{Decided, Departure, Read};
use crate::room::DATAGRAMS_MAX;

/// A port as its session's owner holds it.
pub(crate) struct OwnedPort {
    pub(crate) place: Place,
    /// The number of its bind, unique over the relay's life.
    pub(crate) bind: u64,
    pub(crate) port: u16,
    pub(crate) endpoint: Arc<dyn UdpEndpoint>,
}

/// A side for an owner to open.
pub(crate) struct Opening {
    pub(crate) session: SessionId,
    /// The number of the session's holding, unique over the relay's life.
    pub(crate) incarnation: u64,
    /// Whether the session is new to its owner.
    pub(crate) first: bool,
    pub(crate) side: Side,
    pub(crate) ports: PortPair,
    pub(crate) owned: [OwnedPort; 2],
}

/// What the control task asks of an owner.
pub(crate) enum OwnerCommand {
    /// Answers whether the session is held with the side open.
    Open {
        opening: Opening,
        reply: oneshot::Sender<bool>,
    },
    ExpectFar {
        session: SessionId,
        side: Side,
        far: FarAddress,
        reply: oneshot::Sender<Result<FarChange, ExpectFarError>>,
    },
    /// Nothing of the session leaves once this is answered.
    Close {
        session: SessionId,
        reply: oneshot::Sender<Release>,
    },
    Query {
        session: SessionId,
        reply: oneshot::Sender<Option<SessionReport>>,
    },
    Counts {
        reply: oneshot::Sender<OwnerCounts>,
    },
    /// Drop every session and end.
    End {
        reply: oneshot::Sender<()>,
    },
}

/// What an owner counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct OwnerCounts {
    pub(crate) dropped_unknown_port: u64,
    pub(crate) send_errors: u64,
    pub(crate) stale_arrivals: u64,
    pub(crate) panics: u64,
}

/// What an owner tells the control task of the holding `incarnation` of
/// `session`: once at most that it is idle, once at most that it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnerEvent {
    pub(crate) session: SessionId,
    pub(crate) incarnation: u64,
    pub(crate) what: Told,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Told {
    /// The session raised its inactivity notice.
    Notice(Notice),
    /// A step for the session panicked, or a port of it receives no more: the
    /// owner holds it no more.
    Ended,
}

struct Hosted {
    incarnation: u64,
    ports: Vec<OwnedPort>,
}

pub(crate) struct Owner {
    media: MediaSessions,
    hosted: BTreeMap<SessionId, Hosted>,
    origin: Instant,
    events: mpsc::Sender<OwnerEvent>,
    counts: OwnerCounts,
}

impl Owner {
    /// An owner of no session; `events` has room for what every session the
    /// relay may hold tells ([`OwnerEvent`]).
    pub(crate) fn new(
        config: RelayConfig,
        origin: Instant,
        events: mpsc::Sender<OwnerEvent>,
    ) -> Self {
        Self {
            media: MediaSessions::new(config),
            hosted: BTreeMap::new(),
            origin,
            events,
            counts: OwnerCounts::default(),
        }
    }

    /// The instant the next session may have a notice to raise.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.origin.checked_add(self.media.next_deadline()?)
    }

    pub(crate) fn counts(&self) -> OwnerCounts {
        OwnerCounts { dropped_unknown_port: self.media.dropped_unknown_port(), ..self.counts }
    }

    /// Host the side; `false` for the second side of a session that ended
    /// since its first, and for one whose opening panicked.
    pub(crate) fn open(&mut self, opening: Opening) -> bool {
        let Opening { session, incarnation, first, side, ports, owned } = opening;
        if !first && !self.hosted.contains_key(&session) {
            return false;
        }
        let hosted = Hosted { incarnation, ports: Vec::new() };
        self.hosted.entry(session).or_insert(hosted).ports.extend(owned);
        let now = self.since_origin(Instant::now());
        self.step(session, |media| media.open_side(session, side, ports, now)).is_ok()
    }

    /// State the far address of `side` of `session`. What waited at the
    /// side's ports before is decided first, under the address it had, and
    /// what an endpoint says arrived no earlier than the statement after it:
    /// `departures` is given what is to be sent of either.
    pub(crate) fn expect_far(
        &mut self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        departures: &mut Vec<Departure>,
    ) -> Result<FarChange, ExpectFarError> {
        let now = Instant::now();
        let mut later = Vec::new();
        for (place, bind, read) in self.waiting(session, |place| place.side == side) {
            if read.dated && read.arrived_at >= now {
                later.push((place, bind, read));
            } else {
                self.decide_into(departures, place, bind, read);
            }
        }
        let at = self.since_origin(now);
        let stated = self.step(session, |media| media.expect_far(session, side, far, at));
        for (place, bind, read) in later {
            self.decide_into(departures, place, bind, read);
        }
        stated.unwrap_or(Err(ExpectFarError::NotHeld(session)))
    }

    pub(crate) fn close(&mut self, session: SessionId) -> Release {
        let closed = self.step(session, |media| media.close(session));
        self.hosted.remove(&session);
        closed.unwrap_or(Release::NotHeld)
    }

    pub(crate) fn query(&mut self, session: SessionId) -> Option<SessionReport> {
        self.step(session, |media| media.query(session)).ok().flatten()
    }

    /// Raise the notice of each session due now that is idle, once what waits
    /// at its ports is decided: `departures` is given what is to be sent of
    /// it.
    pub(crate) fn raise_due(&mut self, departures: &mut Vec<Departure>) {
        let now = self.since_origin(Instant::now());
        for session in self.media.due(now) {
            for (place, bind, read) in self.waiting(session, |_| true) {
                self.decide_into(departures, place, bind, read);
            }
            let raised = self.step(session, |media| media.inactive(session, now)).ok().flatten();
            let incarnation = self.hosted.get(&session).map(|hosted| hosted.incarnation);
            if let (Some(notice), Some(incarnation)) = (raised, incarnation) {
                self.tell(OwnerEvent { session, incarnation, what: Told::Notice(notice) });
            }
        }
    }

    /// Decide `read`, had at the port at `place` of the bind numbered `bind`,
    /// as of the instant it arrived. One of a bind its session no longer
    /// holds (released, or bound again since) is counted stale and reaches no
    /// session.
    pub(crate) fn datagram(&mut self, place: Place, bind: u64, read: Read) -> Decided {
        let Some(hosted) = self.hosted.get(&place.session).filter(|h| h.holds(place, bind)) else {
            self.counts.stale_arrivals = self.counts.stale_arrivals.saturating_add(1);
            return Decided::Stale;
        };
        let Read { packet, arrived_at, .. } = read;
        let at = self.since_origin(arrived_at);
        let media = &mut self.media;
        let verdict = contained(|| media.on_datagram(place, packet.src, &packet.raw, at));
        let (from, to) = match verdict {
            Ok(Verdict::Forward { from, to }) => (from, to),
            Ok(Verdict::Drop(_)) => return Decided::Dropped,
            Err(Panicked) => {
                self.end(place.session);
                return Decided::Dropped;
            }
        };
        let Some(out) = hosted.ports.iter().find(|owned| owned.port == from) else {
            self.unsent();
            return Decided::Dropped;
        };
        Decided::Sent(Departure { place, bind, packet, from: out.endpoint.clone(), to })
    }

    /// A send the network refused.
    pub(crate) fn unsent(&mut self) {
        self.counts.send_errors = self.counts.send_errors.saturating_add(1);
    }

    /// The port at `place`, of the bind numbered `bind`, receives no more, or
    /// a step of it panicked: its session ends, unless it is over.
    pub(crate) fn failed(&mut self, place: Place, bind: u64) {
        if self.hosted.get(&place.session).is_some_and(|hosted| hosted.holds(place, bind)) {
            self.end(place.session);
        }
    }

    /// What waits unread at the ports of `session` that `of` picks, oldest
    /// first at each. A port that receives faster than it is read here gives
    /// no more than its room holds. A read that panics ends the session.
    fn waiting(
        &mut self,
        session: SessionId,
        of: impl Fn(Place) -> bool,
    ) -> Vec<(Place, u64, Read)> {
        let mut waiting = Vec::new();
        let Some(hosted) = self.hosted.get(&session) else { return waiting };
        let read = contained(|| {
            for port in hosted.ports.iter().filter(|port| of(port.place)) {
                let endpoint = port.endpoint.as_ref();
                let packets = (0..DATAGRAMS_MAX).map_while(|_| endpoint.try_recv());
                let read = |packet| (port.place, port.bind, Read::now(endpoint, packet));
                waiting.extend(packets.map(read));
            }
        });
        if read.is_err() {
            self.end(session);
        }
        waiting
    }

    fn decide_into(
        &mut self,
        departures: &mut Vec<Departure>,
        place: Place,
        bind: u64,
        read: Read,
    ) {
        if let Decided::Sent(departure) = self.datagram(place, bind, read) {
            departures.push(departure);
        }
    }

    fn since_origin(&self, at: Instant) -> Duration {
        at.saturating_duration_since(self.origin)
    }

    /// `step` on the media state, for `session`, which ends when it panics.
    fn step<T>(
        &mut self,
        session: SessionId,
        step: impl FnOnce(&mut MediaSessions) -> T,
    ) -> Result<T, Panicked> {
        let media = &mut self.media;
        let done = contained(|| step(media));
        if done.is_err() {
            self.end(session);
        }
        done
    }

    /// End `session`, a step of which panicked or a port of which receives no
    /// more: its state is dropped unread and its endpoints let go, for the
    /// control task to unbind.
    fn end(&mut self, session: SessionId) {
        self.counts.panics = self.counts.panics.saturating_add(1);
        self.media.forget(session);
        if let Some(Hosted { incarnation, .. }) = self.hosted.remove(&session) {
            self.tell(OwnerEvent { session, incarnation, what: Told::Ended });
        }
    }

    /// Tell the control task, which has room for `event`
    /// ([`crate::launch`]), unless it is gone.
    fn tell(&self, event: OwnerEvent) {
        let told = self.events.try_send(event);
        debug_assert!(!matches!(told, Err(mpsc::error::TrySendError::Full(_))), "room by design");
    }
}

impl Hosted {
    fn holds(&self, place: Place, bind: u64) -> bool {
        self.ports.iter().any(|port| port.place == place && port.bind == bind)
    }
}
