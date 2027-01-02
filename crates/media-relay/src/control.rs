//! The control task: the one writer of the directory. It takes the handles'
//! commands in their order, binds and unbinds the ports, keeps each session's
//! name and notice address, and hands out the notices. It sees no datagram,
//! and asks a session's owner for what concerns its media.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use media_relay_core::{
    Component, Directory, ExpectFarError, FarAddress, FarChange, InterfaceId, LocalPorts, Notice,
    Place, PortPair, RelayCounters, Release, SessionId, SessionReport, Side, SideCounters,
};
use sip_net::{BindError, SignalingNetwork};
use srtp::Suite;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

use crate::bound::BoundPort;
use crate::contained::{contained_task, Panicked};
use crate::grants::{Drawn, GrantedKey, Grants, SideGrant, StatedSecurity};
use crate::handle::{
    AllocateFailure, Asked, Command, ExpectFarFailure, InterfaceStatus, LastCounts, RelayStatus,
    RenewFailure, Unanswered,
};
use crate::hosting::OwnerKey;
use crate::ledger::Ledger;
use crate::notice::{GoneRoom, NoticeOutlet, NoticeRoutes, NoticesUnread, RelayNotice};
use crate::owner::{Opening, OwnedPort, OwnerCommand, OwnerCounts, OwnerEvent, Statement, Told};
use crate::port::Served;

/// The way to one media owner, and the runtime its tasks run on.
#[derive(Debug, Clone)]
pub(crate) struct OwnerLink {
    pub(crate) key: OwnerKey,
    pub(crate) commands: mpsc::Sender<OwnerCommand>,
    pub(crate) runtime: Handle,
}

/// The relay ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// Its handles closed it, or are gone.
    Closed,
    /// An owner did not start, or is gone, or the control task panicked: no
    /// session is relayed whole.
    Broken,
}

/// A session held: the number of its holding, its bound ports, the keys drawn
/// for its sides, and the room for the notice that it is gone.
struct Held {
    incarnation: u64,
    ports: Vec<BoundPort>,
    /// The sides of `ports`, two ports each, in that order.
    sides: Vec<Side>,
    grants: Grants,
    gone: GoneRoom,
}

/// What reaches the control task.
pub(crate) struct WaysIn {
    pub(crate) commands: mpsc::Receiver<Asked>,
    pub(crate) unanswered: Unanswered,
    pub(crate) events: mpsc::Receiver<OwnerEvent>,
    /// One for each owner gone.
    pub(crate) owners_gone: mpsc::Receiver<()>,
}

/// The control task's state. Invariant: `held` and `directory` hold the same
/// sessions between two commands.
pub(crate) struct Control {
    directory: Directory,
    net: Arc<dyn SignalingNetwork>,
    ways_in: WaysIn,
    owners: Vec<OwnerLink>,
    held: BTreeMap<SessionId, Held>,
    ledger: Ledger,
    routes: NoticeRoutes,
    outlet: NoticeOutlet,
    /// The last number given to a holding.
    numbered: u64,
    unread: u64,
    overflowed: u64,
    panics: u64,
    released: u64,
    gone: u64,
    /// What each owner ended had counted.
    over: Vec<(OwnerCounts, Vec<SideCounters>)>,
    last: Arc<OnceLock<LastCounts>>,
}

impl Control {
    pub(crate) fn new(
        directory: Directory,
        net: Arc<dyn SignalingNetwork>,
        ways_in: WaysIn,
        owners: Vec<OwnerLink>,
        (outlet, last): (NoticeOutlet, Arc<OnceLock<LastCounts>>),
    ) -> Self {
        Self {
            directory,
            net,
            ways_in,
            owners,
            held: BTreeMap::new(),
            ledger: Ledger::default(),
            routes: NoticeRoutes::default(),
            outlet,
            numbered: 0,
            unread: 0,
            overflowed: 0,
            panics: 0,
            released: 0,
            gone: 0,
            over: Vec::new(),
            last,
        }
    }

    /// [`serve`](Self::serve) until the relay ends, then unbind every port and leave
    /// what was counted ([`LastCounts`]). Each session that the end of an owner, or a
    /// panic here, took is told gone, and no command is answered meanwhile.
    pub(crate) async fn run(mut self) {
        let ending = contained_task(self.serve()).await.unwrap_or(Ending::Broken);
        if ending == Ending::Broken {
            self.panics = self.panics.saturating_add(1);
            self.ways_in.commands.close();
            while self.ways_in.commands.try_recv().is_ok() {}
        }
        self.end_all(ending).await;
        let status = self.status_of(self.over.iter().map(|(counts, _)| *counts));
        let interfaces = self.interfaces_of(self.over.iter().map(|(_, traffic)| traffic));
        let _ = self.last.set(LastCounts { status, interfaces });
    }

    /// Serve what the owners tell, then the commands, until a handle closes
    /// the relay, every handle is gone or an owner is.
    async fn serve(&mut self) -> Ending {
        loop {
            let served = tokio::select! {
                biased;
                Some(event) = self.ways_in.events.recv() => {
                    self.told(event).await;
                    Ok(())
                }
                Some(()) = self.ways_in.owners_gone.recv() => Err(Ending::Broken),
                asked = self.ways_in.commands.recv() => match asked {
                    Some(Asked { command, unanswered }) => {
                        let served = self.command(command).await;
                        drop(unanswered);
                        served
                    }
                    None => Err(Ending::Closed),
                },
            };
            if let Err(ending) = served {
                return ending;
            }
        }
    }

    /// Answer `command`. A session whose step panicked at its owner answers
    /// as one not held.
    pub(crate) async fn command(&mut self, command: Command) -> Result<(), Ending> {
        match command {
            Command::Allocate { session, name, side, interface, suites, reply } => {
                let held_as = self.ledger.name_of(session);
                let allocated = if name.is_some() && held_as.is_some() && name != held_as {
                    Err(AllocateFailure::OtherName)
                } else {
                    match self.interface(interface) {
                        Ok(on) => self.allocate(session, side, on, &suites).await?,
                        Err(_) if self.directory.ports_of(session, side).is_some() => {
                            Err(AllocateFailure::HeldOtherwise)
                        }
                        Err(unknown) => Err(unknown),
                    }
                };
                if let (Ok(_), Some(name)) = (&allocated, name) {
                    self.ledger.opened(session, name);
                }
                let _ = reply.send(allocated);
            }
            Command::Renew { session, side, suites, reply } => {
                let _ = reply.send(self.renew(session, side, &suites).await?);
            }
            Command::ExpectFar { session, side, far, security, notices, reply } => {
                let stated = self.state(session, side, far, security).await?;
                if let (Ok(_), Some(to)) = (&stated, notices) {
                    self.routes.stated(session, to);
                }
                let _ = reply.send(stated);
            }
            Command::Release { session, reply } => {
                let mut release = self.close(session).await?;
                match (&mut release, self.held.remove(&session)) {
                    (Release::Released(report), Some(held)) => {
                        self.released = self.released.saturating_add(1);
                        let overflowed = self.free(session, held.ports).await;
                        tell_overflowed(report, &held.sides, &overflowed);
                    }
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
            #[cfg(feature = "testkit")]
            Command::OnOwner { session, step } => {
                let owner = self.owner_of(session)?;
                let sent = owner.commands.send(OwnerCommand::Step { step }).await;
                sent.map_err(|_| Ending::Broken)?;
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
            Command::Interfaces { reply } => {
                let _ = reply.send(self.interfaces().await?);
            }
            Command::Names { reply } => {
                let _ = reply.send(self.ledger.names());
            }
            Command::Close { reply } => {
                self.end_all(Ending::Closed).await;
                let _ = reply.send(());
                return Err(Ending::Closed);
            }
        }
        Ok(())
    }

    /// State `side` of `session` at `far`, the statement judged by the keys the
    /// side was granted.
    async fn state(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        security: StatedSecurity,
    ) -> Result<Result<FarChange, ExpectFarFailure>, Ending> {
        let Some(held) = self.held.get(&session) else {
            return Ok(Err(ExpectFarError::NotHeld(session).into()));
        };
        if let Err(refused) = held.grants.judge(side, &security) {
            return Ok(Err(refused));
        }
        let keys = match security {
            StatedSecurity::Secured(Some(keys)) => Some((keys.tag, keys.party)),
            StatedSecurity::Plain | StatedSecurity::Secured(None) => None,
        };
        let statement = Statement { far, keys };
        let ask = |reply| OwnerCommand::ExpectFar { session, side, statement, reply };
        Ok(self.ask(session, ask).await?.map_err(ExpectFarFailure::from))
    }

    /// Draw the keys of `side` of `session` anew, and have its owner take them
    /// before they are granted.
    async fn renew(
        &mut self,
        session: SessionId,
        side: Side,
        suites: &[Suite],
    ) -> Result<Result<Vec<GrantedKey>, RenewFailure>, Ending> {
        let Some(held) = self.held.get(&session) else { return Ok(Err(RenewFailure::NotHeld)) };
        let Drawn { granted, security } = match held.grants.draw(suites) {
            Ok(drawn) => drawn,
            Err(none) => return Ok(Err(none.into())),
        };
        let ask = |reply| OwnerCommand::Secure { session, side, security, reply };
        let secured = self.ask(session, ask).await?;
        let (Ok(()), Some(held)) = (secured, self.held.get_mut(&session)) else {
            return Ok(Err(RenewFailure::NotHeld));
        };
        held.grants.grant(side, granted.clone());
        Ok(Ok(granted))
    }

    /// What an owner tells of a session, unless that holding of it is over.
    async fn told(&mut self, event: OwnerEvent) {
        let OwnerEvent { session, incarnation, what } = event;
        if self.held.get(&session).map(|held| held.incarnation) != Some(incarnation) {
            return;
        }
        match what {
            Told::Notice(notice, untaken) => {
                drop(untaken);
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
    fn owner_of(&self, session: SessionId) -> Result<&OwnerLink, Ending> {
        let owners = u64::try_from(self.owners.len()).ok();
        let index = owners.and_then(|owners| session.0.checked_rem(owners));
        let index = index.and_then(|index| usize::try_from(index).ok());
        index.and_then(|index| self.owners.get(index)).ok_or(Ending::Broken)
    }

    /// The answer of `session`'s owner to `command`.
    async fn ask<T>(
        &self,
        session: SessionId,
        command: impl FnOnce(oneshot::Sender<T>) -> OwnerCommand,
    ) -> Result<T, Ending> {
        asked(self.owner_of(session)?, command).await
    }

    /// Have `session`'s owner let it go: its last report.
    async fn close(&self, session: SessionId) -> Result<Release, Ending> {
        if !self.held.contains_key(&session) {
            return Ok(Release::NotHeld);
        }
        self.ask(session, |reply| OwnerCommand::Close { session, reply }).await
    }

    /// Unbind the `ports` of `session`, gone from its owner and from `held`,
    /// free its pairs and forget its name and notice address: what each port had
    /// no room for.
    async fn free(&mut self, session: SessionId, mut ports: Vec<BoundPort>) -> Vec<Option<u64>> {
        BoundPort::stop(&mut ports).await;
        let mut overflowed = Vec::with_capacity(ports.len());
        for port in ports {
            overflowed.push(self.unbind(port).await);
        }
        self.directory.release(session);
        self.ledger.released(session);
        self.routes.forget(session);
        overflowed
    }

    /// [`free`](Self::free) what `held` was of `session`, let go with no
    /// release from its controller, and tell it.
    async fn gone(&mut self, session: SessionId, held: Held) {
        self.gone = self.gone.saturating_add(1);
        let notice = self.noticed(Notice::Gone { session });
        self.free(session, held.ports).await;
        held.gone.send(notice);
    }

    /// Unbind `port`, what it lost counted: what it had no room for, `None` where
    /// its unbinding panicked.
    async fn unbind(&mut self, port: BoundPort) -> Option<u64> {
        match contained_task(port.unbind()).await {
            Ok(lost) => {
                self.unread = self.unread.saturating_add(lost.unread);
                self.overflowed = self.overflowed.saturating_add(lost.overflowed);
                Some(lost.overflowed)
            }
            Err(Panicked) => {
                self.panics = self.panics.saturating_add(1);
                None
            }
        }
    }

    /// `notice`, with its session's name and notice address as held now.
    fn noticed(&self, notice: Notice) -> RelayNotice {
        let session = notice.session();
        RelayNotice { notice, name: self.ledger.name_of(session), to: self.routes.to(session) }
    }

    /// The interface a side is asked on by the name `asked`.
    fn interface(&self, asked: Option<Arc<str>>) -> Result<InterfaceId, AllocateFailure> {
        let Some(name) = asked else { return Ok(InterfaceId::FIRST) };
        let named = self.directory.config().interface_named(&name);
        named.ok_or(AllocateFailure::UnknownInterface(name))
    }

    /// The IP of `interface`.
    fn ip(&self, interface: InterfaceId) -> IpAddr {
        self.directory.config().interface(interface).ip()
    }

    /// Bind the pair the directory hands out next on `interface` and open the side
    /// on it. A pair the network refuses is set aside; the next free pair is tried,
    /// each once, only while the refusal is that a port is taken: any other
    /// would meet every pair, and is the answer. A bind that panics sets its
    /// pair aside and ends the session.
    async fn allocate(
        &mut self,
        session: SessionId,
        side: Side,
        interface: InterfaceId,
        suites: &[Suite],
    ) -> Result<Result<SideGrant, AllocateFailure>, Ending> {
        let grants = self.held.get(&session).map(|held| &held.grants);
        if let (Some(ports), Some(grants)) = (self.directory.ports_of(session, side), grants) {
            return Ok(if ports.interface == interface && grants.serves(side, suites) {
                let keys = grants.of(side).to_vec();
                Ok(SideGrant { ip: self.ip(interface), ports: ports.pair, keys })
            } else {
                Err(AllocateFailure::HeldOtherwise)
            });
        }
        let none_yet = Grants::default();
        let mut drawn = match grants.unwrap_or(&none_yet).draw(suites) {
            Ok(drawn) => Some(drawn),
            Err(none) => return Ok(Err(none.into())),
        };
        let room = if self.held.contains_key(&session) {
            None
        } else {
            match self.outlet.room() {
                Ok(room) => Some(room),
                Err(NoticesUnread) => return Ok(Err(AllocateFailure::NoticesUnread)),
            }
        };
        let runtime = self.owner_of(session)?.runtime.clone();
        let mut refused = None;
        for _ in 0..self.directory.free_pairs_on(interface) {
            let Some(pair) = self.directory.next_pair(interface) else {
                break;
            };
            match self.bind_pair(&runtime, pair.on(interface)).await {
                Ok(Ok(bound)) => {
                    let Some(drawn) = drawn.take() else { break };
                    return self.open(session, (side, interface, drawn), room, bound).await;
                }
                Ok(Err(error)) => {
                    self.directory.set_aside_next(interface);
                    let port_taken = error.is_addr_in_use();
                    refused = Some(error);
                    if !port_taken {
                        break;
                    }
                }
                Err(Panicked) => {
                    self.panics = self.panics.saturating_add(1);
                    self.directory.set_aside_next(interface);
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

    /// Bind both of `ports` on `runtime`, RTP first, or neither: an RTP
    /// port whose RTCP port does not bind is unbound, what it received
    /// counted.
    async fn bind_pair(
        &mut self,
        runtime: &Handle,
        ports: LocalPorts,
    ) -> Result<Result<[BoundPort; 2], BindError>, Panicked> {
        let PortPair { rtp, rtcp } = ports.pair;
        let at = |port| SocketAddr::new(self.ip(ports.interface), port);
        let (rtp, rtcp) = (at(rtp), at(rtcp));
        let rtp = match self.bind(runtime, rtp).await? {
            Ok(rtp) => rtp,
            Err(refused) => return Ok(Err(refused)),
        };
        let refused = match self.bind(runtime, rtcp).await {
            Ok(Ok(rtcp)) => return Ok(Ok([rtp, rtcp])),
            Ok(Err(refused)) => Ok(Err(refused)),
            Err(Panicked) => Err(Panicked),
        };
        self.unbind(rtp).await;
        refused
    }

    async fn bind(
        &self,
        runtime: &Handle,
        at: SocketAddr,
    ) -> Result<Result<BoundPort, BindError>, Panicked> {
        contained_task(BoundPort::bind(self.net.as_ref(), runtime, at)).await
    }

    /// Give `side` of `session` the pair `interface` hands out next, bound
    /// as `bound`, and the keys `drawn` for it, `room` being that of a session not held yet; its owner
    /// holds the side before a datagram of it is read. A side its owner does
    /// not take is of a session that ended: what the owner tells of it frees
    /// it.
    async fn open(
        &mut self,
        session: SessionId,
        (side, interface, drawn): (Side, InterfaceId, Drawn),
        room: Option<GoneRoom>,
        bound: [BoundPort; 2],
    ) -> Result<Result<SideGrant, AllocateFailure>, Ending> {
        let link = self.owner_of(session)?.clone();
        let Ok(ports) = self.directory.allocate(session, side, interface) else {
            return Ok(Err(AllocateFailure::Exhausted));
        };
        let first = room.is_some();
        if let Some(gone) = room {
            let incarnation = self.number();
            let (ports, sides, grants) = (Vec::new(), Vec::new(), Grants::default());
            let held = Held { incarnation, ports, sides, grants, gone };
            self.held.insert(session, held);
        }
        let [rtp, rtcp] = bound;
        let places =
            [Component::Rtp, Component::Rtcp].map(|component| Place { session, side, component });
        let [rtp_place, rtcp_place] = places;
        let owned = |place: Place, bound: &BoundPort| OwnedPort {
            place,
            port: ports.port(place.component),
            endpoint: bound.endpoint(),
        };
        let owned = [owned(rtp_place, &rtp), owned(rtcp_place, &rtcp)];
        let ip = self.ip(interface);
        let Some(held) = self.held.get_mut(&session) else {
            return Ok(Err(AllocateFailure::Gone));
        };
        let (incarnation, Drawn { granted: keys, security }) = (held.incarnation, drawn);
        let opening = Opening { session, incarnation, first, side, ports, security, owned };
        let opened = asked(&link, |reply| OwnerCommand::Open { opening, reply }).await?;
        held.sides.push(side);
        for (mut port, place) in [rtp, rtcp].into_iter().zip(places) {
            if opened {
                let endpoint = port.endpoint();
                let unanswered = self.ways_in.unanswered.clone();
                let served = Served { owner: link.key, place, endpoint, unanswered };
                port.serve(&link.runtime, served);
            }
            held.ports.push(port);
        }
        if !opened {
            return Ok(Err(AllocateFailure::Gone));
        }
        held.grants.grant(side, keys.clone());
        Ok(Ok(SideGrant { ip, ports: ports.pair, keys }))
    }

    fn number(&mut self) -> u64 {
        self.numbered = self.numbered.saturating_add(1);
        self.numbered
    }

    async fn status(&self) -> Result<RelayStatus, Ending> {
        let mut counts = Vec::new();
        for owner in &self.owners {
            counts.push(asked(owner, |reply| OwnerCommand::Counts { reply }).await?);
        }
        Ok(self.status_of(counts))
    }

    /// The relay's status, its owners having counted `owners`.
    fn status_of(&self, owners: impl IntoIterator<Item = OwnerCounts>) -> RelayStatus {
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
            opened: self.numbered,
            released: self.released,
            gone: self.gone,
        };
        for counts in owners {
            let OwnerCounts { dropped_unknown_port, send_errors, stale_arrivals, panics } = counts;
            let unknown = &mut status.counters.dropped_unknown_port;
            *unknown = unknown.saturating_add(dropped_unknown_port);
            status.send_errors = status.send_errors.saturating_add(send_errors);
            status.stale_arrivals = status.stale_arrivals.saturating_add(stale_arrivals);
            status.panics = status.panics.saturating_add(panics);
        }
        status
    }

    async fn interfaces(&self) -> Result<Vec<InterfaceStatus>, Ending> {
        let mut traffic = Vec::new();
        for owner in &self.owners {
            traffic.push(asked(owner, |reply| OwnerCommand::Traffic { reply }).await?);
        }
        Ok(self.interfaces_of(&traffic))
    }

    /// Each interface, the owners' sides there having counted `traffic`.
    fn interfaces_of<'t>(
        &self,
        traffic: impl IntoIterator<Item = &'t Vec<SideCounters>>,
    ) -> Vec<InterfaceStatus> {
        let status = self.directory.free().map(|(interface, free_pairs)| InterfaceStatus {
            name: interface.name().to_owned(),
            pairs: usize::from(interface.pairs()),
            free_pairs,
            counters: SideCounters::default(),
        });
        let mut interfaces: Vec<InterfaceStatus> = status.collect();
        for of_owner in traffic {
            for (interface, counted) in interfaces.iter_mut().zip(of_owner) {
                interface.counters.absorb(counted);
            }
        }
        interfaces
    }

    /// Stop every port, end every owner, what it counted kept, then unbind every
    /// port; each session held is told gone when the relay does not end by its
    /// handles.
    async fn end_all(&mut self, ending: Ending) {
        for held in self.held.values_mut() {
            BoundPort::stop(&mut held.ports).await;
        }
        for owner in std::mem::take(&mut self.owners) {
            let counts = asked(&owner, |reply| OwnerCommand::Counts { reply }).await;
            let traffic = asked(&owner, |reply| OwnerCommand::Traffic { reply }).await;
            self.over.extend(counts.ok().zip(traffic.ok()));
            let _ = asked(&owner, |reply| OwnerCommand::End { reply }).await;
        }
        for (session, held) in std::mem::take(&mut self.held) {
            match ending {
                Ending::Broken => self.gone(session, held).await,
                Ending::Closed => drop(self.free(session, held.ports).await),
            }
        }
    }
}

/// Tell in `report` what the two ports of each of `sides` had no room for, by
/// `overflowed`, a port after the other: nothing where one of the two is not known.
fn tell_overflowed(report: &mut SessionReport, sides: &[Side], overflowed: &[Option<u64>]) {
    for (side, ports) in sides.iter().zip(overflowed.chunks(2)) {
        let told = match side {
            Side::A => report.a.as_mut(),
            Side::B => report.b.as_mut(),
        };
        if let Some(told) = told {
            told.overflowed = ports.iter().copied().sum();
        }
    }
}

/// The answer of `owner` to `command`; an owner gone ends the relay.
async fn asked<T>(
    owner: &OwnerLink,
    command: impl FnOnce(oneshot::Sender<T>) -> OwnerCommand,
) -> Result<T, Ending> {
    let (reply, answer) = oneshot::channel();
    owner.commands.send(command(reply)).await.map_err(|_| Ending::Broken)?;
    answer.await.map_err(|_| Ending::Broken)
}
