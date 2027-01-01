//! A media owner's state: the media state of its sessions and their ports'
//! endpoints. Its tasks, each port's ([`crate::port`]) and its own
//! ([`crate::owner_task`]), run on one thread and change it in steps none of
//! which awaits, so a datagram takes no lock. Each step for a session is
//! contained: one that panics ends that session, and the control task is
//! told.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::task::Waker;
use std::time::Duration;

use media_relay_core::{
    Component, ExpectFarError, FarAddress, FarChange, MediaSessions, Notice, Place, PortPair,
    RelayConfig, Release, SessionId, SessionReport, Side, Verdict,
};
use sip_net::UdpEndpoint;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::bound::SOCKET_HOLDS_MAX;
use crate::contained::{contained, Panicked};
use crate::port::{Departure, Read, Stale};

const COMPONENTS: [Component; 2] = [Component::Rtp, Component::Rtcp];

/// A port as its session's owner holds it.
pub(crate) struct OwnedPort {
    pub(crate) place: Place,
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
    ports: Vec<HostedPort>,
}

/// A port of a session, and what its task ([`crate::port`]) leaves here and
/// finds here.
struct HostedPort {
    owned: OwnedPort,
    /// A datagram its task received and has not decided.
    in_hand: Option<Read>,
    /// What its task is to send before it receives the next, oldest first:
    /// [`SOCKET_HOLDS_MAX`] at most.
    leaving: VecDeque<Departure>,
    /// Its task, when it waits.
    idle: Option<Waker>,
}

impl HostedPort {
    fn new(owned: OwnedPort) -> Self {
        Self { owned, in_hand: None, leaving: VecDeque::new(), idle: None }
    }

    /// What is received at the port and undecided, oldest first: no more of
    /// what waits unread than waited as this began, which a socket, that does
    /// not say, bounds by what it can hold.
    fn undecided(&mut self) -> Vec<Read> {
        let endpoint = self.owned.endpoint.as_ref();
        let waiting = endpoint.queue_depth().max(SOCKET_HOLDS_MAX);
        let unread = (0..waiting).map_while(|_| endpoint.try_recv());
        let unread = unread.map(|packet| Read::now(endpoint, packet));
        self.in_hand.take().into_iter().chain(unread).collect()
    }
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
        self.hosted.entry(session).or_insert(hosted).ports.extend(owned.map(HostedPort::new));
        let now = self.since_origin(Instant::now());
        self.step(session, |media| media.open_side(session, side, ports, now)).is_ok()
    }

    /// State the far address of `side` of `session`. What waited at the
    /// side's ports before is decided first, under the address it had, and
    /// what an endpoint says arrived no earlier than the statement after it.
    /// The ports' tasks send it. Once this answers, nothing leaves for an
    /// address the statement takes the side from.
    pub(crate) fn expect_far(
        &mut self,
        session: SessionId,
        side: Side,
        far: FarAddress,
    ) -> Result<FarChange, ExpectFarError> {
        let now = Instant::now();
        let mut later = Vec::new();
        for (place, read) in self.waiting(session, |place| place.side == side) {
            if read.dated && read.arrived_at >= now {
                later.push((place, read));
            } else {
                self.decide_waiting(place, read);
            }
        }
        let at = self.since_origin(now);
        let stated = self.step(session, |media| {
            let to = |media: &MediaSessions, on| media.destination(session, side, on);
            let before = COMPONENTS.map(|on| (on, to(media, on)));
            let stated = media.expect_far(session, side, far, at);
            let moved = before.into_iter().filter(|&(on, before)| to(media, on) != before);
            (stated, moved.map(|(on, _)| on).collect::<Vec<_>>())
        });
        let stated = stated.map(|(stated, moved)| {
            self.withdraw(session, side, &moved);
            stated
        });
        for (place, read) in later {
            self.decide_waiting(place, read);
        }
        stated.unwrap_or(Err(ExpectFarError::NotHeld(session)))
    }

    /// Drop, and count not sent, what the ports of `session` have yet to send
    /// to `side` on the components that `moved` names.
    fn withdraw(&mut self, session: SessionId, side: Side, moved: &[Component]) {
        let Some(hosted) = self.hosted.get_mut(&session) else { return };
        let mut withdrawn = Vec::new();
        for port in &mut hosted.ports {
            let Place { side: arrival, component, .. } = port.owned.place;
            if arrival != side && moved.contains(&component) {
                withdrawn.extend(port.leaving.drain(..));
            }
        }
        withdrawn.iter().for_each(|_| self.unsent());
    }

    /// Let `session` go. What its ports have yet to send is not sent, and
    /// counted so.
    pub(crate) fn close(&mut self, session: SessionId) -> Release {
        let closed = self.step(session, |media| media.close(session));
        if let Some(hosted) = self.hosted.remove(&session) {
            hosted.ports.iter().flat_map(|port| &port.leaving).for_each(|_| self.unsent());
        }
        closed.unwrap_or(Release::NotHeld)
    }

    pub(crate) fn query(&mut self, session: SessionId) -> Option<SessionReport> {
        self.step(session, |media| media.query(session)).ok().flatten()
    }

    /// Raise the notice of each session due now that is idle, once what waits
    /// at its ports is decided, for the ports' tasks to send.
    pub(crate) fn raise_due(&mut self) {
        let now = self.since_origin(Instant::now());
        for session in self.media.due(now) {
            for (place, read) in self.waiting(session, |_| true) {
                self.decide_waiting(place, read);
            }
            let raised = self.step(session, |media| media.inactive(session, now)).ok().flatten();
            let incarnation = self.hosted.get(&session).map(|hosted| hosted.incarnation);
            if let (Some(notice), Some(incarnation)) = (raised, incarnation) {
                self.tell(OwnerEvent { session, incarnation, what: Told::Notice(notice) });
            }
        }
    }

    /// Decide `read`, had at the port at `place`, as of the instant it
    /// arrived: what is to be sent of it, if it is not dropped. One of a session
    /// no longer held is counted stale. None reaches a later holding of the
    /// session: the control task opens that once the tasks of the ports
    /// before are over.
    pub(crate) fn datagram(
        &mut self,
        place: Place,
        read: Read,
    ) -> Result<Option<Departure>, Stale> {
        let Some(hosted) = self.hosted.get(&place.session) else {
            return self.stale();
        };
        let Read { packet, arrived_at, .. } = read;
        let at = self.since_origin(arrived_at);
        let media = &mut self.media;
        let verdict = contained(|| media.on_datagram(place, packet.src, &packet.raw, at));
        let (from, to) = match verdict {
            Ok(Verdict::Forward { from, to }) => (from, to),
            Ok(Verdict::Drop(_)) => return Ok(None),
            Err(Panicked) => {
                self.end(place.session);
                return Ok(None);
            }
        };
        let Some(out) = hosted.ports.iter().find(|port| port.owned.port == from) else {
            self.unsent();
            return Ok(None);
        };
        Ok(Some(Departure { place, packet, from: out.owned.endpoint.clone(), to }))
    }

    /// Keep `read`, had at the port at `place`, undecided, until its task asks
    /// for it ([`held`](Self::held)) or the owner decides what waits there.
    pub(crate) fn hold(&mut self, place: Place, read: Read) {
        if let Some(port) = self.port_mut(place) {
            port.in_hand = Some(read);
        }
    }

    /// [`datagram`](Self::datagram) for the one kept at `place`; none to send
    /// when it was decided meanwhile.
    pub(crate) fn held(&mut self, place: Place) -> Result<Option<Departure>, Stale> {
        if !self.hosted.contains_key(&place.session) {
            return self.stale();
        }
        let read = self.port_mut(place).and_then(|port| port.in_hand.take());
        read.map_or(Ok(None), |read| self.datagram(place, read))
    }

    /// What the task of the port at `place` is to send next; with nothing to
    /// send, `task` is woken when there is.
    pub(crate) fn leaving(&mut self, place: Place, task: &Waker) -> Option<Departure> {
        let port = self.port_mut(place)?;
        let departure = port.leaving.pop_front();
        if departure.is_none() && !port.idle.as_ref().is_some_and(|idle| idle.will_wake(task)) {
            port.idle = Some(task.clone());
        }
        departure
    }

    fn port_mut(&mut self, place: Place) -> Option<&mut HostedPort> {
        let hosted = self.hosted.get_mut(&place.session)?;
        hosted.ports.iter_mut().find(|port| port.owned.place == place)
    }

    fn stale(&mut self) -> Result<Option<Departure>, Stale> {
        self.counts.stale_arrivals = self.counts.stale_arrivals.saturating_add(1);
        Err(Stale)
    }

    /// A datagram decided and not sent: the network refuses it, its session is
    /// over, its destination moved, or its port has too many to send.
    pub(crate) fn unsent(&mut self) {
        self.counts.send_errors = self.counts.send_errors.saturating_add(1);
    }

    /// The port at `place` receives no more, or a step of it panicked: its
    /// session ends, unless it is over.
    pub(crate) fn failed(&mut self, place: Place) {
        if self.hosted.contains_key(&place.session) {
            self.end(place.session);
        }
    }

    /// What is undecided at the ports of `session` that `of` picks, oldest
    /// first at each. A read that panics ends the session.
    fn waiting(&mut self, session: SessionId, of: impl Fn(Place) -> bool) -> Vec<(Place, Read)> {
        let mut waiting = Vec::new();
        let Some(hosted) = self.hosted.get_mut(&session) else { return waiting };
        let read = contained(|| {
            for port in hosted.ports.iter_mut().filter(|port| of(port.owned.place)) {
                let place = port.owned.place;
                waiting.extend(port.undecided().into_iter().map(|read| (place, read)));
            }
        });
        if read.is_err() {
            self.end(session);
        }
        waiting
    }

    /// Decide `read`, which waited at the port at `place`, and leave it to the
    /// port's task to send; one past what the port may have to send is
    /// dropped and counted.
    fn decide_waiting(&mut self, place: Place, read: Read) {
        let Ok(Some(departure)) = self.datagram(place, read) else { return };
        if let Some(port) = self.port_mut(place) {
            if port.leaving.len() >= SOCKET_HOLDS_MAX {
                return self.unsent();
            }
            port.leaving.push_back(departure);
            if let Some(idle) = port.idle.take() {
                idle.wake();
            }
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
