//! A media owner's state: the media state of its sessions and their ports'
//! endpoints. Its tasks, each port's ([`crate::port`]) and its own
//! ([`crate::owner_task`]), run on one thread and change it in steps none of
//! which awaits, so a datagram takes no lock. Each step for a session is
//! contained: one that panics ends that session, and the control task is
//! told.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Waker;
use std::time::Duration;

use media_relay_core::{
    Arrival, Carried, Component, Crossing, ExpectFarError, FarAddress, FarChange, FarKeys, Forward,
    Leaving, LocalPort, LocalPorts, MediaSessions, Notice, Place, RelayConfig, Release, SessionId,
    SessionReport, Side, SideCounters, SideSecurity,
};
use sip_net::{UdpEndpoint, UdpPacket};
use srtp::MasterKey;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::bound::SOCKET_HOLDS_MAX;
use crate::contained::{contained, Panicked};
use crate::port::{Departure, Read, Stale};

const COMPONENTS: [Component; 2] = [Component::Rtp, Component::Rtcp];

/// A port as its session's owner holds it.
pub(crate) struct OwnedPort {
    pub(crate) place: Place,
    pub(crate) port: LocalPort,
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
    pub(crate) ports: LocalPorts,
    pub(crate) security: SideSecurity,
    pub(crate) owned: [OwnedPort; 2],
}

/// A side's far address, and on a secured side the tag of our key and the key
/// of the party.
pub(crate) struct Statement {
    pub(crate) far: FarAddress,
    pub(crate) keys: Option<(u32, Arc<MasterKey>)>,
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
        statement: Statement,
        reply: oneshot::Sender<Result<FarChange, ExpectFarError>>,
    },
    /// Nothing leaves under the keys the side had once this is answered.
    Secure {
        session: SessionId,
        side: Side,
        security: SideSecurity,
        reply: oneshot::Sender<Result<(), ExpectFarError>>,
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
    /// What the sides on each interface counted, in the configuration's order.
    Traffic {
        reply: oneshot::Sender<Vec<SideCounters>>,
    },
    /// Run `step` on the owner's thread.
    #[cfg(feature = "testkit")]
    Step {
        step: Box<dyn FnOnce() + Send>,
    },
    /// Drop every session and end.
    End {
        reply: oneshot::Sender<()>,
    },
}

/// How long a session's notice waits for what was decided before it fell due and
/// is still to be sealed: provisional.
const SEALED_WITHIN: Duration = Duration::from_secs(1);

/// What an owner counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct OwnerCounts {
    pub(crate) dropped_unknown_port: u64,
    pub(crate) send_errors: u64,
    pub(crate) stale_arrivals: u64,
    pub(crate) panics: u64,
}

/// What an owner tells the control task of the holding `incarnation` of
/// `session`: that it is idle, one such notice at most waiting to be taken, and
/// once at most that it ended.
#[derive(Debug)]
pub(crate) struct OwnerEvent {
    pub(crate) session: SessionId,
    pub(crate) incarnation: u64,
    pub(crate) what: Told,
}

#[derive(Debug)]
pub(crate) enum Told {
    /// The session raised an inactivity notice.
    Notice(Notice, Untaken),
    /// A step for the session panicked, or a port of it receives no more: the
    /// owner holds it no more.
    Ended,
}

/// Held by a notice until the control task takes it.
#[derive(Debug)]
pub(crate) struct Untaken {
    _place: Arc<()>,
}

/// The place a session has for one notice the control task has not taken.
#[derive(Default)]
struct NoticePlace(Arc<()>);

impl NoticePlace {
    /// The place, unless a notice waits in it.
    fn take(&mut self) -> Option<Untaken> {
        Arc::get_mut(&mut self.0)?;
        Some(Untaken { _place: self.0.clone() })
    }
}

struct Hosted {
    incarnation: u64,
    notice_place: NoticePlace,
    /// Whether its notice waits for what was still to be sealed as it fell due.
    notice_waits: bool,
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
    leaving: VecDeque<Waiting>,
    /// Its task, when it waits.
    idle: Option<Waker>,
}

/// A datagram decided and not sent yet, in the clear, whatever its side's keys.
struct Waiting {
    packet: UdpPacket,
    from: Arc<dyn UdpEndpoint>,
    to: SocketAddr,
    leaving: Leaving,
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
        let unread = unread.map(Read::now);
        self.in_hand.take().into_iter().chain(unread).collect()
    }
}

pub(crate) struct Owner {
    media: MediaSessions,
    hosted: BTreeMap<SessionId, Hosted>,
    origin: Instant,
    events: mpsc::Sender<OwnerEvent>,
    counts: OwnerCounts,
    /// Where a datagram that will wait is opened.
    room: Vec<u8>,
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
            room: Vec::new(),
        }
    }

    /// The instant the next session may have a notice to raise.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.origin.checked_add(self.media.next_deadline()?)
    }

    pub(crate) fn counts(&self) -> OwnerCounts {
        OwnerCounts { dropped_unknown_port: self.media.dropped_unknown_port(), ..self.counts }
    }

    pub(crate) fn traffic(&self) -> Vec<SideCounters> {
        self.media.traffic()
    }

    /// Host the side; `false` for the second side of a session that ended
    /// since its first, and for one whose opening panicked.
    pub(crate) fn open(&mut self, opening: Opening) -> bool {
        let Opening { session, incarnation, first, side, ports, security, owned } = opening;
        if !first && !self.hosted.contains_key(&session) {
            return false;
        }
        let notice_place = NoticePlace::default();
        let hosted = Hosted { incarnation, notice_place, notice_waits: false, ports: Vec::new() };
        self.hosted.entry(session).or_insert(hosted).ports.extend(owned.map(HostedPort::new));
        let now = self.since_origin(Instant::now());
        let opened = self.step(session, |media| {
            media.open_side(session, side, ports, now);
            media.secure(session, side, security)
        });
        matches!(opened, Ok(Ok(())))
    }

    /// State the far address of `side` of `session`, its party's keys with it on
    /// a secured side ([`changed`](Self::changed)).
    pub(crate) fn expect_far(
        &mut self,
        session: SessionId,
        side: Side,
        Statement { far, keys }: Statement,
    ) -> Result<FarChange, ExpectFarError> {
        self.changed(session, side, |media, now| match &keys {
            None => media.expect_far(session, side, far, now),
            Some((ours, party)) => {
                let keys = FarKeys { ours: *ours, party };
                media.expect_secured_far(session, side, far, keys, now)
            }
        })
    }

    /// Have `side` of `session` cross as `security` says from now on
    /// ([`changed`](Self::changed)).
    pub(crate) fn secure(
        &mut self,
        session: SessionId,
        side: Side,
        security: SideSecurity,
    ) -> Result<(), ExpectFarError> {
        self.changed(session, side, |media, _| media.secure(session, side, security))
    }

    /// `change` made to `side` of `session`. What waited at the side's ports
    /// before is decided first, under the address and the keys it had, and what
    /// an endpoint says arrived no earlier than the change after it. The ports'
    /// tasks send it. Once this answers, nothing leaves for an address the change
    /// takes the side from, the reports of a party that receives no speech
    /// included, nor under a key it takes from it, nor speech from the RTP port
    /// for a party it puts on hold. Speech decided before and waiting at the RTCP
    /// port leaves: what waits is told apart by its port alone.
    fn changed<T>(
        &mut self,
        session: SessionId,
        side: Side,
        change: impl FnOnce(&mut MediaSessions, Duration) -> Result<T, ExpectFarError>,
    ) -> Result<T, ExpectFarError> {
        let now = Instant::now();
        let mut later = Vec::new();
        for (place, read) in self.waiting(session, |place| place.side == side) {
            if read.is_dated() && read.arrived_at >= now {
                later.push((place, read));
            } else {
                self.decide_waiting(place, read);
            }
        }
        let at = self.since_origin(now);
        let changed = self.step(session, |media| {
            let to = |media: &MediaSessions, on| {
                (media.destination(session, side, on), media.far_party(session, side, on))
            };
            let before = COMPONENTS.map(|on| (on, to(media, on)));
            let changed = change(media, at);
            let moved = before.into_iter().filter(|&(on, before)| to(media, on) != before);
            (changed, moved.map(|(on, _)| on).collect::<Vec<_>>())
        });
        let changed = changed.map(|(changed, moved)| {
            self.withdraw(session, side, &moved);
            changed
        });
        for (place, read) in later {
            self.decide_waiting(place, read);
        }
        changed.unwrap_or(Err(ExpectFarError::NotHeld(session)))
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
    /// at its ports is decided, for the ports' tasks to send. The ports of one
    /// whose activity moved its deadline are not read. What is then still
    /// to be sealed is activity only if it is: the notice waits [`SEALED_WITHIN`]
    /// for it, once, and not for what comes meanwhile. One that falls due while
    /// the last is not taken yet is dropped.
    pub(crate) fn raise_due(&mut self) {
        let now = self.since_origin(Instant::now());
        for session in self.media.due(now) {
            if self.put_off(session, now) {
                continue;
            }
            for (place, read) in self.waiting(session, |_| true) {
                self.decide_waiting(place, read);
            }
            if self.notice_waits(session, now) {
                continue;
            }
            let raised = self.step(session, |media| media.inactive(session, now)).ok().flatten();
            let (Some(notice), Some(hosted)) = (raised, self.hosted.get_mut(&session)) else {
                continue;
            };
            let incarnation = hosted.incarnation;
            if let Some(untaken) = hosted.notice_place.take() {
                self.tell(OwnerEvent { session, incarnation, what: Told::Notice(notice, untaken) });
            }
        }
    }

    /// Whether `session`, due `now`, is due later instead, its activity having
    /// moved: its next notice may then wait anew ([`notice_waits`](Self::notice_waits)).
    fn put_off(&mut self, session: SessionId, now: Duration) -> bool {
        let put_off = self.step(session, |media| media.put_off(session, now)) == Ok(true);
        if let Some(hosted) = self.hosted.get_mut(&session).filter(|_| put_off) {
            hosted.notice_waits = false;
        }
        put_off
    }

    /// Whether the notice of `session`, due `now`, waits for what its ports have
    /// to send.
    fn notice_waits(&mut self, session: SessionId, now: Duration) -> bool {
        let Some(hosted) = self.hosted.get_mut(&session) else { return false };
        let leaving = hosted.ports.iter().any(|port| !port.leaving.is_empty());
        hosted.notice_waits = leaving && !hosted.notice_waits;
        let at = now.saturating_add(SEALED_WITHIN);
        hosted.notice_waits && self.step(session, |media| media.look_again(session, at)) == Ok(true)
    }

    /// Decide `read`, had at the port at `place`, as of the instant it
    /// arrived: what is to be sent of it at once, sealed where its side is
    /// secured, if it is not dropped. One of a session no longer held is counted
    /// stale. None reaches a later holding of the session: the control task opens
    /// that once the tasks of the ports before are over.
    pub(crate) fn datagram(
        &mut self,
        place: Place,
        read: Read,
        room: &mut Vec<u8>,
    ) -> Result<Option<Departure>, Stale> {
        if !self.hosted.contains_key(&place.session) {
            return self.stale();
        }
        let Read { packet, arrived_at, .. } = read;
        let at = self.since_origin(arrived_at);
        let crossed =
            self.step(place.session, |media| media.cross(place, packet.src, &packet.raw, room, at));
        let Ok(Crossing::Send { from, to, carried }) = crossed else { return Ok(None) };
        let from = self.endpoint(place.session, from);
        Ok(from.map(|from| Departure { place, packet, carried, from, to }))
    }

    /// The endpoint of `session`'s port `port`; without one, a datagram decided
    /// from there is counted unsent.
    fn endpoint(&mut self, session: SessionId, port: LocalPort) -> Option<Arc<dyn UdpEndpoint>> {
        let ports = self.hosted.get(&session).map(|hosted| hosted.ports.as_slice());
        let port = ports.unwrap_or_default().iter().find(|held| held.owned.port == port);
        let endpoint = port.map(|port| port.owned.endpoint.clone());
        if endpoint.is_none() {
            self.unsent();
        }
        endpoint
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
    pub(crate) fn held(
        &mut self,
        place: Place,
        room: &mut Vec<u8>,
    ) -> Result<Option<Departure>, Stale> {
        if !self.hosted.contains_key(&place.session) {
            return self.stale();
        }
        let read = self.port_mut(place).and_then(|port| port.in_hand.take());
        read.map_or(Ok(None), |read| self.datagram(place, read, room))
    }

    /// What the task of the port at `place` is to send next, now, sealed where
    /// its side is secured: one that may not be is passed over. With nothing to
    /// send, `task` is woken when there is.
    pub(crate) fn leaving(
        &mut self,
        place: Place,
        task: &Waker,
        room: &mut Vec<u8>,
    ) -> Option<Departure> {
        loop {
            let port = self.port_mut(place)?;
            let Some(Waiting { packet, from, to, leaving }) = port.leaving.pop_front() else {
                if !port.idle.as_ref().is_some_and(|idle| idle.will_wake(task)) {
                    port.idle = Some(task.clone());
                }
                return None;
            };
            let sealed = self.step(place.session, |media| media.seal(leaving, &packet.raw, room));
            if let Ok(Ok(carried)) = sealed {
                return Some(Departure { place, packet, carried, from, to });
            }
        }
    }

    fn port_mut(&mut self, place: Place) -> Option<&mut HostedPort> {
        let hosted = self.hosted.get_mut(&place.session)?;
        hosted.ports.iter_mut().find(|port| port.owned.place == place)
    }

    fn stale(&mut self) -> Result<Option<Departure>, Stale> {
        self.counts.stale_arrivals = self.counts.stale_arrivals.saturating_add(1);
        Err(Stale)
    }

    /// A datagram decided and not sent, for a cause other than its side's keys
    /// ([`RelayStatus::send_errors`](crate::RelayStatus::send_errors)).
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
        if !self.hosted.contains_key(&place.session) {
            let _ = self.stale();
            return;
        }
        let Read { mut packet, arrived_at, .. } = read;
        let at = self.since_origin(arrived_at);
        let mut room = std::mem::take(&mut self.room);
        let arrived = self.step(place.session, |media| {
            media.arrive(place, packet.src, &packet.raw, &mut room, at)
        });
        if let Ok(Arrival::Forward(Forward { from, to, carried, leaving })) = arrived {
            if carried == Carried::InRoom {
                packet.raw = room.clone().into();
            }
            if let Some(from) = self.endpoint(place.session, from) {
                self.leave(place, Waiting { packet, from, to, leaving });
            }
        }
        self.room = room;
    }

    fn leave(&mut self, place: Place, waiting: Waiting) {
        let Some(port) = self.port_mut(place) else { return };
        if port.leaving.len() >= SOCKET_HOLDS_MAX {
            return self.unsent();
        }
        port.leaving.push_back(waiting);
        if let Some(idle) = port.idle.take() {
            idle.wake();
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
    /// more: its state is dropped, its counters alone read, and its endpoints let go, for the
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
