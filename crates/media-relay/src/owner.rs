//! A media owner: the one task that holds its sessions' media state, takes
//! their datagrams and sends them on. Nothing it holds is shared, so a
//! datagram takes no lock. Each step for a session is contained: one that
//! panics ends that session, and the control task is told.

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

use crate::bound::{Arrival, Datagram};
use crate::contained::{contained, contained_task, Panicked};
use crate::handle::Command;

/// The datagrams an owner takes before it looks at its timer again.
const BATCH_MAX: usize = 64;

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
    commands: mpsc::Receiver<OwnerCommand>,
    arrivals: mpsc::Receiver<Arrival>,
    events: mpsc::Sender<OwnerEvent>,
    /// The handles' queue at the control task, read for its length alone.
    handles: mpsc::WeakSender<Command>,
    counts: OwnerCounts,
    ended: bool,
}

impl Owner {
    /// An owner of no session; `events` has room for what every session the
    /// relay may hold tells ([`OwnerEvent`]).
    pub(crate) fn new(
        config: RelayConfig,
        origin: Instant,
        commands: mpsc::Receiver<OwnerCommand>,
        arrivals: mpsc::Receiver<Arrival>,
        events: mpsc::Sender<OwnerEvent>,
        handles: mpsc::WeakSender<Command>,
    ) -> Self {
        Self {
            media: MediaSessions::new(config),
            hosted: BTreeMap::new(),
            origin,
            commands,
            arrivals,
            events,
            handles,
            counts: OwnerCounts::default(),
            ended: false,
        }
    }

    /// Serve commands, then due notices, then arrivals, until told to end or
    /// the control task is gone. A due notice first takes the arrivals queued
    /// when the timer fires, each at the instant it arrived; a datagram a
    /// port's reader hands over after that is forwarded after the notice, as
    /// the crate's inactivity contract allows. The timer is one sleep
    /// re-aimed at the sessions' next deadline.
    pub(crate) async fn run(&mut self) {
        let timer = tokio::time::sleep_until(self.origin);
        tokio::pin!(timer);
        let mut armed: Option<Duration> = None;
        while !self.ended {
            let deadline = self.media.next_deadline();
            if deadline != armed {
                armed = deadline.and_then(|at| {
                    timer.as_mut().reset(self.origin.checked_add(at)?);
                    Some(at)
                });
            }
            tokio::select! {
                biased;
                command = self.commands.recv() => match command {
                    Some(command) => self.command(command),
                    None => return,
                },
                () = &mut timer, if armed.is_some() => {
                    armed = None;
                    self.take_queued(self.arrivals.len()).await;
                    self.raise_due();
                }
                Some(arrival) = self.arrivals.recv() => {
                    self.commands_beside_arrivals().await;
                    self.arrival(arrival).await;
                    self.take_queued(self.arrivals.len().min(BATCH_MAX)).await;
                }
            }
        }
    }

    fn now(&self) -> Duration {
        Instant::now().saturating_duration_since(self.origin)
    }

    /// Take `queued` arrivals, each behind the commands queued by then.
    async fn take_queued(&mut self, queued: usize) {
        for _ in 0..queued {
            self.take_commands();
            let Ok(arrival) = self.arrivals.try_recv() else {
                return;
            };
            self.arrival(arrival).await;
        }
    }

    fn take_commands(&mut self) {
        while let Ok(command) = self.commands.try_recv() {
            self.command(command);
        }
    }

    /// Take the commands queued at the relay beside an arrival, which act
    /// before it: when the handles have one queued, the yield lets the
    /// control task, ready by then, hand it over. One queued after the
    /// arrival was taken acts after it. A current-thread runtime alone makes
    /// the order exact.
    async fn commands_beside_arrivals(&mut self) {
        let queued = |handles: mpsc::Sender<Command>| handles.capacity() < handles.max_capacity();
        if self.handles.upgrade().is_some_and(queued) {
            tokio::task::yield_now().await;
        }
        self.take_commands();
    }

    fn command(&mut self, command: OwnerCommand) {
        match command {
            OwnerCommand::Open { opening, reply } => {
                let _ = reply.send(self.open(opening));
            }
            OwnerCommand::ExpectFar { session, side, far, reply } => {
                let now = self.now();
                let stated = self.step(session, |media| media.expect_far(session, side, far, now));
                let _ = reply.send(stated.unwrap_or(Err(ExpectFarError::NotHeld(session))));
            }
            OwnerCommand::Close { session, reply } => {
                let closed = self.step(session, |media| media.close(session));
                self.hosted.remove(&session);
                let _ = reply.send(closed.unwrap_or(Release::NotHeld));
            }
            OwnerCommand::Query { session, reply } => {
                let report = self.step(session, |media| media.query(session));
                let _ = reply.send(report.ok().flatten());
            }
            OwnerCommand::Counts { reply } => {
                let dropped_unknown_port = self.media.dropped_unknown_port();
                let _ = reply.send(OwnerCounts { dropped_unknown_port, ..self.counts });
            }
            OwnerCommand::End { reply } => {
                self.hosted.clear();
                self.ended = true;
                let _ = reply.send(());
            }
        }
    }

    /// Host the side; `false` for the second side of a session that ended
    /// since its first, and for one whose opening panicked.
    fn open(&mut self, opening: Opening) -> bool {
        let Opening { session, incarnation, first, side, ports, owned } = opening;
        if !first && !self.hosted.contains_key(&session) {
            return false;
        }
        let hosted = Hosted { incarnation, ports: Vec::new() };
        self.hosted.entry(session).or_insert(hosted).ports.extend(owned);
        let now = self.now();
        self.step(session, |media| media.open_side(session, side, ports, now)).is_ok()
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
    /// more: its state is dropped unread
    /// and its endpoints let go, for the control task to unbind.
    fn end(&mut self, session: SessionId) {
        self.counts.panics = self.counts.panics.saturating_add(1);
        self.media.forget(session);
        if let Some(Hosted { incarnation, .. }) = self.hosted.remove(&session) {
            self.tell(OwnerEvent { session, incarnation, what: Told::Ended });
        }
    }

    /// Raise the notice of each session due now that is idle.
    fn raise_due(&mut self) {
        let now = self.now();
        for session in self.media.due(now) {
            let raised = self.step(session, |media| media.inactive(session, now)).ok().flatten();
            let incarnation = self.hosted.get(&session).map(|hosted| hosted.incarnation);
            if let (Some(notice), Some(incarnation)) = (raised, incarnation) {
                self.tell(OwnerEvent { session, incarnation, what: Told::Notice(notice) });
            }
        }
    }

    /// Tell the control task, which has room for `event`
    /// ([`crate::launch`]), unless it is gone.
    fn tell(&self, event: OwnerEvent) {
        let told = self.events.try_send(event);
        debug_assert!(!matches!(told, Err(mpsc::error::TrySendError::Full(_))), "room by design");
    }

    /// Feed `arrival` to its session at the instant it arrived and send what
    /// is decided. One of a bind its session no longer holds (released, or
    /// bound again since) is counted stale and reaches no session. A send
    /// that cannot be made at once fails at once
    /// ([`send_to`](UdpEndpoint::send_to)), so no session waits on another's.
    async fn arrival(&mut self, arrival: Arrival) {
        let Arrival { place, bind, datagram } = arrival;
        let hosted = self.hosted.get(&place.session);
        let Some(hosted) = hosted.filter(|h| h.ports.iter().any(|p| p.is(place, bind))) else {
            let datagrams = u64::from(datagram.is_some());
            self.counts.stale_arrivals = self.counts.stale_arrivals.saturating_add(datagrams);
            return;
        };
        let Some(Datagram { arrived_at, packet, turn: _turn }) = datagram else {
            self.end(place.session);
            return;
        };
        let arrived_at = arrived_at.saturating_duration_since(self.origin);
        let media = &mut self.media;
        let forwarded = contained_task(async {
            let verdict = media.on_datagram(place, packet.src, &packet.raw, arrived_at);
            let Verdict::Forward { from, to } = verdict else { return true };
            match hosted.ports.iter().find(|owned| owned.port == from) {
                Some(owned) => owned.endpoint.send_to(&packet.raw, to).await.is_ok(),
                None => false,
            }
        });
        match forwarded.await {
            Ok(true) => {}
            Ok(false) => self.counts.send_errors = self.counts.send_errors.saturating_add(1),
            Err(Panicked) => self.end(place.session),
        }
    }
}

#[cfg(test)]
impl Owner {
    /// The number of the bind the port at `place` holds now.
    pub(crate) fn bind_at(&self, place: Place) -> Option<u64> {
        let hosted = self.hosted.get(&place.session)?;
        hosted.ports.iter().find(|owned| owned.place == place).map(|owned| owned.bind)
    }
}

impl OwnedPort {
    fn is(&self, place: Place, bind: u64) -> bool {
        self.place == place && self.bind == bind
    }
}
