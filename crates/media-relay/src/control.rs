//! The control task: the one writer of the directory. It takes the handles'
//! commands in their order, binds and unbinds the ports, keeps each session's
//! name and notice address, and hands out the notices. It sees no datagram,
//! and asks a session's owner for what concerns its media.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use media_relay_core::{
    Component, Directory, ExpectFarError, Notice, Place, PortPair, RelayCounters, Release,
    SessionId, Side,
};
use sip_net::{BindError, SignalingNetwork};
use tokio::sync::{mpsc, oneshot};

use crate::bound::{Arrival, BoundPort};
use crate::contained::{contained_task, Panicked};
use crate::handle::{AllocateFailure, Command, RelayStatus};
use crate::ledger::Ledger;
use crate::notice::{GoneRoom, NoticeOutlet, NoticeRoutes, NoticesUnread, RelayNotice};
use crate::owner::{Opening, OwnedPort, OwnerCommand, OwnerCounts, OwnerEvent, Told};

/// The way to one media owner.
#[derive(Debug, Clone)]
pub(crate) struct OwnerLink {
    pub(crate) commands: mpsc::Sender<OwnerCommand>,
    pub(crate) arrivals: mpsc::Sender<Arrival>,
}

/// The relay ends: a handle closed it, or an owner is gone.
pub(crate) struct Ending;

/// A session held: the number of its holding, its bound ports, and the room
/// for the notice that it is gone.
struct Held {
    incarnation: u64,
    ports: Vec<BoundPort>,
    gone: GoneRoom,
}

/// The control task's state. Invariant: `held` and `directory` hold the same
/// sessions between two commands.
pub(crate) struct Control {
    directory: Directory,
    net: Arc<dyn SignalingNetwork>,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Receiver<OwnerEvent>,
    pub(crate) owners: Vec<OwnerLink>,
    held: BTreeMap<SessionId, Held>,
    ledger: Ledger,
    routes: NoticeRoutes,
    outlet: NoticeOutlet,
    /// The last number given to a bind or a holding.
    numbered: u64,
    unread: u64,
    overflowed: u64,
    panics: u64,
}

impl Control {
    pub(crate) fn new(
        directory: Directory,
        net: Arc<dyn SignalingNetwork>,
        commands: mpsc::Receiver<Command>,
        events: mpsc::Receiver<OwnerEvent>,
        owners: Vec<OwnerLink>,
        outlet: NoticeOutlet,
    ) -> Self {
        Self {
            directory,
            net,
            commands,
            events,
            owners,
            held: BTreeMap::new(),
            ledger: Ledger::default(),
            routes: NoticeRoutes::default(),
            outlet,
            numbered: 0,
            unread: 0,
            overflowed: 0,
            panics: 0,
        }
    }

    /// Serve what the owners tell, then the commands, until a handle closes
    /// the relay or every handle is gone; then unbind every port.
    pub(crate) async fn run(mut self) {
        loop {
            let served = tokio::select! {
                biased;
                Some(event) = self.events.recv() => {
                    self.told(event).await;
                    Ok(())
                }
                command = self.commands.recv() => match command {
                    Some(command) => self.command(command).await,
                    None => Err(Ending),
                },
            };
            if served.is_err() {
                break;
            }
        }
        self.end_all().await;
    }

    /// Answer `command`. A session whose step panicked at its owner answers
    /// as one not held.
    pub(crate) async fn command(&mut self, command: Command) -> Result<(), Ending> {
        match command {
            Command::Allocate { session, name, side, reply } => {
                let allocated = self.allocate(session, side).await?;
                if let (Ok(_), Some(name)) = (&allocated, name) {
                    self.ledger.opened(session, name);
                }
                let _ = reply.send(allocated);
            }
            Command::ExpectFar { session, side, far, notices, reply } => {
                let stated = if self.held.contains_key(&session) {
                    let ask = |reply| OwnerCommand::ExpectFar { session, side, far, reply };
                    self.ask(session, ask).await?
                } else {
                    Err(ExpectFarError::NotHeld(session))
                };
                if let (Ok(_), Some(to)) = (&stated, notices) {
                    self.routes.stated(session, to);
                }
                let _ = reply.send(stated);
            }
            Command::Release { session, reply } => {
                let release = self.close(session).await?;
                match (&release, self.held.remove(&session)) {
                    (Release::Released(_), Some(held)) => self.free(session, held.ports).await,
                    (Release::NotHeld, Some(held)) => self.gone(session, held).await,
                    (_, None) => {}
                }
                let _ = reply.send(release);
            }
            #[cfg(feature = "testkit")]
            Command::Expire { session, reply } => {
                let expired = matches!(self.close(session).await?, Release::Released(_));
                if let Some(held) = self.held.remove(&session) {
                    self.gone(session, held).await;
                }
                let _ = reply.send(expired);
            }
            Command::Query { session, reply } => {
                let report = if self.held.contains_key(&session) {
                    self.ask(session, |reply| OwnerCommand::Query { session, reply }).await?
                } else {
                    None
                };
                let _ = reply.send(report);
            }
            Command::Status { reply } => {
                let _ = reply.send(self.status().await?);
            }
            Command::Names { reply } => {
                let _ = reply.send(self.ledger.names());
            }
            Command::Close { reply } => {
                self.end_all().await;
                let _ = reply.send(());
                return Err(Ending);
            }
        }
        Ok(())
    }

    /// What an owner tells of a session, unless that holding of it is over.
    pub(crate) async fn told(&mut self, event: OwnerEvent) {
        let OwnerEvent { session, incarnation, what } = event;
        if self.held.get(&session).map(|held| held.incarnation) != Some(incarnation) {
            return;
        }
        match what {
            Told::Notice(notice) => {
                let notice = self.noticed(notice);
                self.outlet.inactive(notice, self.held.len());
            }
            Told::Ended => {
                if let Some(held) = self.held.remove(&session) {
                    self.gone(session, held).await;
                }
            }
        }
    }

    /// The owner `session` is with for its life, by its id alone.
    fn owner_of(&self, session: SessionId) -> Option<&OwnerLink> {
        let owners = u64::try_from(self.owners.len()).ok()?;
        let index = session.0.checked_rem(owners)?;
        self.owners.get(usize::try_from(index).ok()?)
    }

    /// The answer of `session`'s owner to `command`.
    async fn ask<T>(
        &self,
        session: SessionId,
        command: impl FnOnce(oneshot::Sender<T>) -> OwnerCommand,
    ) -> Result<T, Ending> {
        asked(self.owner_of(session).ok_or(Ending)?, command).await
    }

    /// Have `session`'s owner let it go: its last report.
    async fn close(&self, session: SessionId) -> Result<Release, Ending> {
        if !self.held.contains_key(&session) {
            return Ok(Release::NotHeld);
        }
        self.ask(session, |reply| OwnerCommand::Close { session, reply }).await
    }

    /// Unbind the `ports` of `session`, gone from its owner and from `held`,
    /// free its pairs and forget its name and notice address.
    async fn free(&mut self, session: SessionId, ports: Vec<BoundPort>) {
        for port in ports {
            self.unbind(port).await;
        }
        self.directory.release(session);
        self.ledger.released(session);
        self.routes.forget(session);
    }

    /// [`free`](Self::free) what `held` was of `session`, let go with no
    /// release from its controller, and tell it.
    async fn gone(&mut self, session: SessionId, held: Held) {
        let notice = self.noticed(Notice::Gone { session });
        self.free(session, held.ports).await;
        held.gone.send(notice);
    }

    async fn unbind(&mut self, port: BoundPort) {
        match contained_task(port.unbind()).await {
            Ok(lost) => {
                self.unread = self.unread.saturating_add(lost.unread);
                self.overflowed = self.overflowed.saturating_add(lost.overflowed);
            }
            Err(Panicked) => self.panics = self.panics.saturating_add(1),
        }
    }

    /// `notice`, with its session's name and notice address as held now.
    fn noticed(&self, notice: Notice) -> RelayNotice {
        let session = notice.session();
        RelayNotice { notice, name: self.ledger.name_of(session), to: self.routes.to(session) }
    }

    /// Bind the pair the directory hands out next and open the side on it. A
    /// pair the network refuses is set aside; the next free pair is tried,
    /// each once, only while the refusal is that a port is taken: any other
    /// would meet every pair, and is the answer. A bind that panics sets its
    /// pair aside and ends the session.
    async fn allocate(
        &mut self,
        session: SessionId,
        side: Side,
    ) -> Result<Result<PortPair, AllocateFailure>, Ending> {
        if let Some(ports) = self.directory.ports_of(session, side) {
            return Ok(Ok(ports));
        }
        let room = if self.held.contains_key(&session) {
            None
        } else {
            match self.outlet.room() {
                Ok(room) => Some(room),
                Err(NoticesUnread) => return Ok(Err(AllocateFailure::NoticesUnread)),
            }
        };
        let mut refused = None;
        for _ in 0..self.directory.free_pairs() {
            let Some(pair) = self.directory.next_pair() else {
                break;
            };
            match self.bind_pair(pair).await {
                Ok(Ok(bound)) => return self.open(session, side, room, bound).await,
                Ok(Err(error)) => {
                    self.directory.set_aside_next();
                    let port_taken = error.is_addr_in_use();
                    refused = Some(error);
                    if !port_taken {
                        break;
                    }
                }
                Err(Panicked) => {
                    self.panics = self.panics.saturating_add(1);
                    self.directory.set_aside_next();
                    self.close(session).await?;
                    if let Some(held) = self.held.remove(&session) {
                        self.gone(session, held).await;
                    }
                    return Ok(Err(AllocateFailure::Gone));
                }
            }
        }
        Ok(Err(refused.map_or(AllocateFailure::Exhausted, AllocateFailure::Bind)))
    }

    /// Bind both ports of `pair`, RTP first, or neither: an RTP port whose
    /// RTCP port does not bind is unbound, what it received counted.
    async fn bind_pair(
        &mut self,
        pair: PortPair,
    ) -> Result<Result<[BoundPort; 2], BindError>, Panicked> {
        let rtp = match self.bind(pair.rtp).await? {
            Ok(rtp) => rtp,
            Err(refused) => return Ok(Err(refused)),
        };
        let refused = match self.bind(pair.rtcp).await {
            Ok(Ok(rtcp)) => return Ok(Ok([rtp, rtcp])),
            Ok(Err(refused)) => Ok(Err(refused)),
            Err(Panicked) => Err(Panicked),
        };
        self.unbind(rtp).await;
        refused
    }

    async fn bind(&self, port: u16) -> Result<Result<BoundPort, BindError>, Panicked> {
        let at = SocketAddr::new(self.directory.config().ip(), port);
        contained_task(BoundPort::bind(self.net.as_ref(), at)).await
    }

    /// Give `side` of `session` the pair the directory hands out next, bound
    /// as `bound`, `room` being that of a session not held yet; its owner
    /// holds the side before a datagram of it is read. A side its owner does
    /// not take is of a session that ended: what the owner tells of it frees
    /// it.
    async fn open(
        &mut self,
        session: SessionId,
        side: Side,
        room: Option<GoneRoom>,
        bound: [BoundPort; 2],
    ) -> Result<Result<PortPair, AllocateFailure>, Ending> {
        let link = self.owner_of(session).ok_or(Ending)?.clone();
        let Ok(ports) = self.directory.allocate(session, side) else {
            return Ok(Err(AllocateFailure::Exhausted));
        };
        let first = room.is_some();
        if let Some(gone) = room {
            let incarnation = self.number();
            self.held.insert(session, Held { incarnation, ports: Vec::new(), gone });
        }
        let binds = [self.number(), self.number()];
        let [rtp, rtcp] = bound;
        let places =
            [Component::Rtp, Component::Rtcp].map(|component| Place { session, side, component });
        let [rtp_place, rtcp_place] = places;
        let [rtp_bind, rtcp_bind] = binds;
        let owned = |place: Place, bind, bound: &BoundPort| OwnedPort {
            place,
            bind,
            port: ports.port(place.component),
            endpoint: bound.endpoint(),
        };
        let owned = [owned(rtp_place, rtp_bind, &rtp), owned(rtcp_place, rtcp_bind, &rtcp)];
        let Some(held) = self.held.get_mut(&session) else {
            return Ok(Err(AllocateFailure::Gone));
        };
        let opening = Opening { session, incarnation: held.incarnation, first, side, ports, owned };
        let opened = asked(&link, |reply| OwnerCommand::Open { opening, reply }).await?;
        for (mut port, (place, bind)) in [rtp, rtcp].into_iter().zip(places.into_iter().zip(binds))
        {
            if opened {
                port.read(place, bind, link.arrivals.clone());
            }
            held.ports.push(port);
        }
        Ok(if opened { Ok(ports) } else { Err(AllocateFailure::Gone) })
    }

    fn number(&mut self) -> u64 {
        self.numbered = self.numbered.saturating_add(1);
        self.numbered
    }

    async fn status(&self) -> Result<RelayStatus, Ending> {
        let bound = self.held.values().flat_map(|held| &held.ports);
        let mut status = RelayStatus {
            counters: RelayCounters {
                dropped_unknown_port: 0,
                sessions: self.directory.sessions(),
                free_pairs: self.directory.free_pairs(),
            },
            send_errors: 0,
            stale_arrivals: self.unread,
            overflowed: bound.fold(self.overflowed, |n, port| n.saturating_add(port.overflowed())),
            panics: self.panics,
            notices_dropped: self.outlet.dropped(),
        };
        for owner in &self.owners {
            let counts = asked(owner, |reply| OwnerCommand::Counts { reply }).await?;
            let OwnerCounts { dropped_unknown_port, send_errors, stale_arrivals, panics } = counts;
            let unknown = &mut status.counters.dropped_unknown_port;
            *unknown = unknown.saturating_add(dropped_unknown_port);
            status.send_errors = status.send_errors.saturating_add(send_errors);
            status.stale_arrivals = status.stale_arrivals.saturating_add(stale_arrivals);
            status.panics = status.panics.saturating_add(panics);
        }
        Ok(status)
    }

    /// End every owner, then unbind every port.
    async fn end_all(&mut self) {
        for owner in std::mem::take(&mut self.owners) {
            let _ = asked(&owner, |reply| OwnerCommand::End { reply }).await;
        }
        for (_, held) in std::mem::take(&mut self.held) {
            for port in held.ports {
                self.unbind(port).await;
            }
        }
    }
}

/// The answer of `owner` to `command`; an owner gone ends the relay.
async fn asked<T>(
    owner: &OwnerLink,
    command: impl FnOnce(oneshot::Sender<T>) -> OwnerCommand,
) -> Result<T, Ending> {
    let (reply, answer) = oneshot::channel();
    owner.commands.send(command(reply)).await.map_err(|_| Ending)?;
    answer.await.map_err(|_| Ending)
}
