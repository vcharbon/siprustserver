//! The relay task: the one owner of the core state, its bound ports and its
//! inactivity timer.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use media_relay_core::{Notice, PortPair, Relay, RelayConfig, Release, SessionId, Side, Verdict};
use sip_net::{BindError, SignalingNetwork};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::bound::{Arrival, BoundPort};
use crate::handle::{AllocateFailure, Command, RelayHandle, RelayStatus};
use crate::ledger::Ledger;
use crate::notice::{NoticeRoutes, RelayNotice};

#[cfg(test)]
mod tests;

/// The inbound queue bound of each relay port.
const PORT_QUEUE_MAX: usize = 1024;
/// The datagrams the port readers may hand over before the relay task takes
/// them.
const ARRIVALS_MAX: usize = 1024;
/// The commands the handles may queue before the relay task takes them.
const COMMANDS_MAX: usize = 64;

/// Start a relay on `net` over `config`, its ports bound at the
/// configuration's [`ip`](RelayConfig::ip). The relay's clock is
/// `tokio::time`; its origin is this call. Returns the handle its commands go
/// through and the channel its notices come out of, each with its session's
/// name and notice address ([`RelayNotice`]).
pub fn spawn(
    net: Arc<dyn SignalingNetwork>,
    config: RelayConfig,
) -> (RelayHandle, mpsc::UnboundedReceiver<RelayNotice>) {
    #[expect(clippy::disallowed_methods, reason = "COMMANDS_MAX is not zero")]
    let (commands_tx, commands) = mpsc::channel(COMMANDS_MAX);
    #[expect(clippy::disallowed_methods, reason = "ARRIVALS_MAX is not zero")]
    let (arrivals_tx, arrivals) = mpsc::channel(ARRIVALS_MAX);
    let (notices_tx, notices) = mpsc::unbounded_channel();
    let actor = Actor::new(net, config, arrivals_tx, notices_tx);
    tokio::spawn(shared_loop::run(actor.run(commands, arrivals)));
    (RelayHandle { commands: commands_tx }, notices)
}

/// The relay task's state. Each bound port carries the generation of its
/// bind, unique over the task's life, and an arrival counts only when its
/// generation is the one its port holds now.
struct Actor {
    core: Relay,
    net: Arc<dyn SignalingNetwork>,
    origin: Instant,
    ports: BTreeMap<u16, BoundPort>,
    arrivals_tx: mpsc::Sender<Arrival>,
    notices: mpsc::UnboundedSender<RelayNotice>,
    ledger: Ledger,
    routes: NoticeRoutes,
    generations: u64,
    send_errors: u64,
    stale_arrivals: u64,
}

impl Actor {
    fn new(
        net: Arc<dyn SignalingNetwork>,
        config: RelayConfig,
        arrivals_tx: mpsc::Sender<Arrival>,
        notices: mpsc::UnboundedSender<RelayNotice>,
    ) -> Self {
        Self {
            core: Relay::new(config),
            net,
            origin: Instant::now(),
            ports: BTreeMap::new(),
            arrivals_tx,
            notices,
            ledger: Ledger::default(),
            routes: NoticeRoutes::default(),
            generations: 0,
            send_errors: 0,
            stale_arrivals: 0,
        }
    }

    /// Serve commands, then due notices, then arrivals, in that order within
    /// a poll: a Release and an Allocate queued beside an arrival act first.
    /// A due notice first feeds the core the arrivals queued when the timer
    /// fires, each at the instant it was read; a datagram a port's reader
    /// hands over after that is forwarded after the notice, as the crate's
    /// inactivity contract allows. The timer is one sleep re-aimed
    /// at the core's `next_deadline`; `b2bua::timers::TimerService` keys B2BUA
    /// call timers and has nothing to hold here.
    async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut arrivals: mpsc::Receiver<Arrival>,
    ) {
        let timer = tokio::time::sleep_until(self.origin);
        tokio::pin!(timer);
        let mut armed: Option<Duration> = None;
        loop {
            let deadline = self.core.next_deadline();
            if deadline != armed {
                armed = deadline.and_then(|at| {
                    let instant = self.origin.checked_add(at)?;
                    timer.as_mut().reset(instant);
                    Some(at)
                });
            }
            tokio::select! {
                biased;
                command = commands.recv() => match command {
                    Some(command) => {
                        if self.command(command).await.is_break() {
                            return;
                        }
                    }
                    None => break,
                },
                () = &mut timer, if armed.is_some() => {
                    armed = None;
                    self.take_queued(&mut arrivals).await;
                    for notice in self.core.poll_inactivity(self.now()) {
                        let _ = self.notices.send(self.noticed(notice));
                    }
                }
                Some(arrival) = arrivals.recv() => self.arrival(arrival).await,
            }
        }
        self.unbind_all().await;
    }

    fn now(&self) -> Duration {
        Instant::now().saturating_duration_since(self.origin)
    }

    /// Answer `command`; `Break` once it closed the relay.
    async fn command(&mut self, command: Command) -> ControlFlow<()> {
        match command {
            Command::Allocate { session, name, side, reply } => {
                let allocated = self.allocate(session, side).await;
                if let (Ok(_), Some(name)) = (&allocated, name) {
                    self.ledger.opened(session, name);
                }
                let _ = reply.send(allocated);
            }
            Command::ExpectFar { session, side, far, notices, reply } => {
                let stated = self.core.expect_far(session, side, far, self.now());
                if let (Ok(_), Some(to)) = (&stated, notices) {
                    self.routes.stated(session, to);
                }
                let _ = reply.send(stated);
            }
            Command::Release { session, reply } => {
                let release = self.release(session).await;
                let _ = reply.send(release);
            }
            Command::Expire { session, reply } => {
                let gone = self.noticed(Notice::Gone { session });
                let expired = matches!(self.release(session).await, Release::Released(_));
                if expired {
                    let _ = self.notices.send(gone);
                }
                let _ = reply.send(expired);
            }
            Command::Query { session, reply } => {
                let _ = reply.send(self.core.query(session));
            }
            Command::Status { reply } => {
                let _ = reply.send(RelayStatus {
                    counters: self.core.counters(),
                    send_errors: self.send_errors,
                    stale_arrivals: self.stale_arrivals,
                });
            }
            Command::Names { reply } => {
                let _ = reply.send(self.ledger.names());
            }
            Command::Close { reply } => {
                self.unbind_all().await;
                let _ = reply.send(());
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    /// Release `session` in the core, then unbind its ports, the ledger
    /// counting a named session released and its notice address forgotten.
    async fn release(&mut self, session: SessionId) -> Release {
        let release = self.core.release(session);
        if let Release::Released(report) = &release {
            self.ledger.released(session);
            self.routes.forget(session);
            for side in [report.a, report.b].into_iter().flatten() {
                self.unbind(side.ports).await;
            }
        }
        release
    }

    /// `notice`, with its session's name and notice address as the task
    /// holds them now.
    fn noticed(&self, notice: Notice) -> RelayNotice {
        let session = notice.session();
        RelayNotice { notice, name: self.ledger.name_of(session), to: self.routes.to(session) }
    }

    /// Bind the pair the core hands out next and allocate it to the side; a
    /// pair the network refuses is set aside and the next free pair tried,
    /// each free pair once. The answer is a bind refusal, the last one, only
    /// when no free pair binds.
    async fn allocate(
        &mut self,
        session: SessionId,
        side: Side,
    ) -> Result<PortPair, AllocateFailure> {
        if let Some(ports) = self.core.ports_of(session, side) {
            return Ok(ports);
        }
        let mut refused = None;
        for _ in 0..self.core.counters().free_pairs {
            let Some(pair) = self.core.next_pair() else {
                break;
            };
            match self.bind_pair(pair).await {
                Ok((rtp, rtcp)) => {
                    let now = self.now();
                    let ports = self
                        .core
                        .allocate(session, side, now)
                        .map_err(|_| AllocateFailure::Exhausted)?;
                    self.ports.insert(pair.rtp, rtp);
                    self.ports.insert(pair.rtcp, rtcp);
                    return Ok(ports);
                }
                Err(error) => {
                    self.core.set_aside_next();
                    refused = Some(error);
                }
            }
        }
        Err(refused.map_or(AllocateFailure::Exhausted, AllocateFailure::Bind))
    }

    /// Bind both ports of `pair`, or neither.
    async fn bind_pair(&mut self, pair: PortPair) -> Result<(BoundPort, BoundPort), BindError> {
        let rtp = self.bind(pair.rtp).await?;
        match self.bind(pair.rtcp).await {
            Ok(rtcp) => Ok((rtp, rtcp)),
            Err(refused) => {
                rtp.unbind().await;
                Err(refused)
            }
        }
    }

    async fn bind(&mut self, port: u16) -> Result<BoundPort, BindError> {
        self.generations = self.generations.saturating_add(1);
        let addr = SocketAddr::new(self.core.config().ip(), port);
        let arrivals = self.arrivals_tx.clone();
        BoundPort::bind(self.net.as_ref(), addr, PORT_QUEUE_MAX, self.generations, arrivals).await
    }

    async fn unbind(&mut self, ports: PortPair) {
        for port in [ports.rtp, ports.rtcp] {
            if let Some(bound) = self.ports.remove(&port) {
                bound.unbind().await;
            }
        }
    }

    async fn unbind_all(&mut self) {
        for (_, bound) in std::mem::take(&mut self.ports) {
            bound.unbind().await;
        }
    }

    /// Handle each arrival queued now, and none queued after.
    async fn take_queued(&mut self, arrivals: &mut mpsc::Receiver<Arrival>) {
        for _ in 0..arrivals.len() {
            let Ok(arrival) = arrivals.try_recv() else {
                return;
            };
            self.arrival(arrival).await;
        }
    }

    /// Feed `arrival` to the core at the instant it was read and send what
    /// the core decides. An arrival read by a bind that is not its port's
    /// current one (the port is released, or bound again since) is counted
    /// stale and never reaches the core.
    async fn arrival(&mut self, arrival: Arrival) {
        let Arrival { port, generation, read_at, packet } = arrival;
        let current = self.ports.get(&port).map(|bound| bound.generation);
        if current != Some(generation) {
            self.stale_arrivals = self.stale_arrivals.saturating_add(1);
            return;
        }
        let read = read_at.saturating_duration_since(self.origin);
        let Verdict::Forward { from, to } =
            self.core.on_datagram(port, packet.src, packet.raw.len(), read)
        else {
            return;
        };
        let sent = match self.ports.get(&from) {
            Some(bound) => bound.endpoint.send_to(&packet.raw, to).await.is_ok(),
            None => false,
        };
        if !sent {
            self.send_errors = self.send_errors.saturating_add(1);
        }
    }
}
