//! In-memory simulated `SignalingNetwork`.
//!
//! Routes datagrams by destination `SocketAddr` through an in-process table —
//! no real sockets. Each `send_to` spawns a detached task that sleeps the
//! configured transit delay then delivers into the destination endpoint's
//! queue, preserving fire-and-forget UDP semantics (send returns immediately;
//! the packet arrives later). This is the fake-transport fabric: a scenario
//! runs in zero wall-time under a paused tokio clock.
//!
//! Per-node partition gating belongs with the cluster harness, not here.
//! `send_fault` (per-pair send failure injection) and `send_fate` (a chosen
//! datagram lost, or held in flight past the transit so later ones overtake
//! it) live here, as they are pure-network fault primitives.
//!
//! A shared address ([`SimulatedSignalingNetwork::share_address`]) is an
//! address several endpoints serve, each sender's flow delivered to one of
//! them, as an ECMP next hop spreads flows.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use layer_harness::time::now_ms;
use sip_clock::Clock;
use sip_message::Bytes;
use sip_net::stream::{ByteStreams, StreamEndpoint, StreamWatch};
use sip_net::{Arrival, BindStreamOpts, StreamCounters};

use crate::net::{Counters, SignalingNetwork, UdpEndpoint};
use crate::queue::PacketQueue;
use crate::streams::SimulatedStreams;
use crate::types::{
    BindError, BindErrorReason, BindUdpOpts, PreIngressAction, PreIngressHook, SendError, SendNote,
    SendTap, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};

/// Optional per-pair send-failure injector: `(src, dst) -> Some(reason)` fails
/// that send synchronously.
pub type SendFault = Arc<dyn Fn(SocketAddr, SocketAddr) -> Option<String> + Send + Sync>;

/// Optional per-datagram hold: `(src, dst, datagram) -> Some(extra)` delivers
/// that datagram `extra` later than the fabric's transit, so a datagram sent
/// after it on the same path may arrive first (see
/// [`SimulatedSignalingNetwork::with_send_delay`]).
pub type SendDelay = Arc<dyn Fn(SocketAddr, SocketAddr, &[u8]) -> Option<Duration> + Send + Sync>;

/// What the fabric does with one datagram a sender handed it: what an
/// unreliable transport may do to it (RFC 3261 §18: UDP loses and delays;
/// the transaction layer's retransmissions recover).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// Delivered after the fabric's transit.
    Deliver,
    /// Never delivered; the send still succeeds, and the sender's send tap
    /// is told of the loss ([`SendNote::LossModel`]).
    Lose,
    /// Delivered this much later than the transit.
    Late(Duration),
}

/// Optional per-datagram fate: `(src, dst, datagram) -> Fate` (see
/// [`SimulatedSignalingNetwork::with_send_fate`]).
pub type SendFate = Arc<dyn Fn(SocketAddr, SocketAddr, &[u8]) -> Fate + Send + Sync>;

/// The flow picker of a shared address: `src -> slot` names the member a
/// datagram from `src` is delivered to (see
/// [`SimulatedSignalingNetwork::share_address`]).
pub type FlowPick = Arc<dyn Fn(SocketAddr) -> usize + Send + Sync>;

struct BoundEndpoint {
    queue: Arc<PacketQueue>,
    counters: Arc<Counters>,
    pre_ingress: Option<PreIngressHook>,
    /// This bind's arrival-stamp timeline (see [`BindUdpOpts::clock`]).
    clock: Clock,
}

/// What an address routes to: one endpoint, or the members of a shared
/// address and the picker spreading senders' flows over them.
enum Route {
    One(BoundEndpoint),
    Shared { pick: FlowPick, members: Vec<Option<BoundEndpoint>> },
}

impl Route {
    /// The endpoint a datagram from `src` reaches: the picked member of a
    /// shared address, `None` when that member is not bound.
    fn target(&self, src: SocketAddr) -> Option<&BoundEndpoint> {
        match self {
            Route::One(b) => Some(b),
            Route::Shared { pick, members } => members.get(pick(src)).and_then(Option::as_ref),
        }
    }

    /// The endpoint bound in slot `member` of a shared address, or alone at
    /// its address when `member` is `None`.
    fn bound(&self, member: Option<usize>) -> Option<&BoundEndpoint> {
        match (self, member) {
            (Route::One(b), None) => Some(b),
            (Route::Shared { members, .. }, Some(slot)) => members.get(slot)?.as_ref(),
            _ => None,
        }
    }

    /// Every endpoint bound at the address.
    fn endpoints(&self) -> Box<dyn Iterator<Item = &BoundEndpoint> + '_> {
        match self {
            Route::One(b) => Box::new(std::iter::once(b)),
            Route::Shared { members, .. } => Box::new(members.iter().flatten()),
        }
    }
}

struct SimShared {
    routing: Mutex<HashMap<SocketAddr, Route>>,
    undeliverable: Mutex<Vec<UndeliveredPacket>>,
    in_flight: AtomicI64,
    transit_delay_ms: u64,
    send_fault: Option<SendFault>,
    send_fate: Option<SendFate>,
    datagrams_only: Option<&'static str>,
    unnamed_peers: Option<&'static str>,
}

/// A stream endpoint and its address, for as long as its owner holds it.
type Listening = (SocketAddr, Weak<dyn UdpEndpoint>);

/// The simulated network. Clone shares the routing fabric.
#[derive(Clone)]
pub struct SimulatedSignalingNetwork {
    shared: Arc<SimShared>,
    streams: SimulatedStreams,
    stream_binds: Arc<Mutex<Vec<StreamWatch>>>,
    listening: Arc<Mutex<Vec<Listening>>>,
}

impl SimulatedSignalingNetwork {
    /// Build a fabric with the given per-hop transit delay (ms).
    ///
    /// A request for `0` is coerced to `1`. Zero transit under a paused runtime
    /// is a determinism trap: delivery is a spawned `sleep(0)` task that races
    /// the multi-stage pipeline (txn actor → router → dispatcher → net), so a
    /// response is processed a turn late (during the next `advance`) and a timer
    /// cancel can land after the timer already fired. A non-zero delay makes
    /// every `recv` park the runtime and auto-advance deterministically. There
    /// is no upside to zero for timer/paused tests, so it is forbidden here.
    pub fn new(transit_delay_ms: u64) -> Self {
        let transit_delay_ms = transit_delay_ms.max(1);
        Self {
            streams: SimulatedStreams::new(Duration::from_millis(transit_delay_ms)),
            stream_binds: Arc::default(),
            listening: Arc::default(),
            shared: Arc::new(SimShared {
                routing: Mutex::new(HashMap::new()),
                undeliverable: Mutex::new(Vec::new()),
                in_flight: AtomicI64::new(0),
                transit_delay_ms,
                send_fault: None,
                send_fate: None,
                datagrams_only: None,
                unnamed_peers: None,
            }),
        }
    }

    /// The connections of this network, which its stream binds open, for a test
    /// to break. The datagram faults of the network do not touch them.
    pub fn streams(&self) -> &SimulatedStreams {
        &self.streams
    }

    /// The stream endpoint at `from` holds a connection to `to` once this is over: it pings
    /// there (RFC 5626 §3.5.1), on one it opens where it has none. No layer above this
    /// network sees the ping.
    pub async fn connect(&self, from: SocketAddr, to: SocketAddr) {
        let at_from =
            |(at, endpoint): &Listening| (*at == from).then(|| endpoint.upgrade()).flatten();
        let endpoint = self.listening.lock().unwrap().iter().rev().find_map(at_from);
        let endpoint = endpoint.unwrap_or_else(|| panic!("no stream endpoint at {from}"));
        endpoint.send_to(b"\r\n\r\n", to).await.expect("a ping leaves");
    }

    /// A run on this network never moves to connections, for `reason`: what a
    /// scenario declares when it holds only over datagrams and the network
    /// cannot tell.
    pub fn datagrams_only(mut self, reason: &'static str) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("datagrams_only must run before the fabric is shared")
            .datagrams_only = Some(reason);
        self
    }

    /// Why a run on this network needs datagrams: it declares so, or it fails,
    /// loses or holds chosen ones, what no connection does to a message.
    pub fn needs_datagrams(&self) -> Option<&'static str> {
        let faults = self.shared.send_fault.is_some() || self.shared.send_fate.is_some();
        self.shared.datagrams_only.or(faults.then_some("its network faults datagrams"))
    }

    /// The peers of a run on this network are never authenticated, for `reason`:
    /// what a scenario declares when a party of it writes from an address that is
    /// another peer's where each address proves a name.
    pub fn unnamed_peers(mut self, reason: &'static str) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("unnamed_peers must run before the fabric is shared")
            .unnamed_peers = Some(reason);
        self
    }

    /// Why a run on this network needs peers nobody authenticates, if it does.
    pub fn needs_unnamed_peers(&self) -> Option<&'static str> {
        self.shared.unnamed_peers
    }

    /// Install a per-pair send-fault injector.
    pub fn with_send_fault(mut self, fault: SendFault) -> Self {
        // The fabric is freshly built here (single owner), so unwrap is safe.
        Arc::get_mut(&mut self.shared)
            .expect("with_send_fault must run before the fabric is shared")
            .send_fault = Some(fault);
        self
    }

    /// Install a per-datagram hold: each datagram `delay` holds arrives that
    /// much later than the transit, so a datagram sent after it and held
    /// less overtakes it, as a network reorders. A held send still returns at
    /// once. Panics once the fabric is shared.
    pub fn with_send_delay(self, delay: SendDelay) -> Self {
        self.with_send_fate(Arc::new(move |src, dst, buf| {
            delay(src, dst, buf).map_or(Fate::Deliver, Fate::Late)
        }))
    }

    /// Install a per-datagram fate: each datagram is delivered, lost or held
    /// past the transit as `fate` says ([`Fate`]). A send
    /// still returns at once, whatever its fate. Panics once the fabric is
    /// shared.
    pub fn with_send_fate(mut self, fate: SendFate) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("with_send_fate must run before the fabric is shared")
            .send_fate = Some(fate);
        self
    }

    /// Make `addr` an address several endpoints serve, each sender's flow
    /// delivered to one of them, as an ECMP next hop spreads flows. From now
    /// on every bind at `addr` joins it as a member, taking the lowest free
    /// slot (the first bind is member 0); a datagram to `addr` from `src` is
    /// delivered to member `pick(src)` and is undeliverable when that member
    /// is not bound; a member sends with source `addr`; dropping a member
    /// frees only its slot. Runs on any clone. Panics when `addr` is already
    /// bound alone.
    pub fn share_address(&self, addr: SocketAddr, pick: FlowPick) {
        let mut routing = self.shared.routing.lock().unwrap();
        match routing.get_mut(&addr) {
            None => {
                routing.insert(addr, Route::Shared { pick, members: Vec::new() });
            }
            Some(Route::Shared { pick: current, .. }) => *current = pick,
            Some(Route::One(_)) => panic!("{addr} is already bound alone"),
        }
    }
}

#[async_trait]
impl SignalingNetwork for SimulatedSignalingNetwork {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let addr = opts.addr;
        let queue = Arc::new(PacketQueue::new(opts.queue_max));
        let counters = Arc::new(Counters::default());

        let bound = BoundEndpoint {
            queue: queue.clone(),
            counters: counters.clone(),
            pre_ingress: opts.pre_ingress.clone(),
            clock: opts.clock.clone(),
        };
        let member = {
            let mut routing = self.shared.routing.lock().unwrap();
            match routing.get_mut(&addr) {
                None => {
                    routing.insert(addr, Route::One(bound));
                    None
                }
                Some(Route::Shared { members, .. }) => {
                    let slot = members.iter().position(Option::is_none).unwrap_or(members.len());
                    if slot == members.len() {
                        members.push(None);
                    }
                    members[slot] = Some(bound);
                    Some(slot)
                }
                Some(Route::One(_)) => {
                    return Err(BindError {
                        reason: BindErrorReason::AlreadyBound,
                        addr,
                        message: format!("already bound: {addr}"),
                    });
                }
            }
        };

        Ok(Box::new(SimEndpoint {
            addr,
            member,
            queue,
            counters,
            queue_max: opts.queue_max,
            shared: self.shared.clone(),
            send_tap: OnceLock::new(),
        }))
    }

    async fn bind_stream(&self, opts: BindStreamOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let streams = Arc::new(self.streams.of_one_endpoint());
        let endpoint = StreamEndpoint::bind(streams, opts).await?;
        self.stream_binds.lock().unwrap().push(endpoint.watch());
        let at = endpoint.local_addr();
        let endpoint: Arc<dyn UdpEndpoint> = Arc::new(endpoint);
        self.listening.lock().unwrap().push((at, Arc::downgrade(&endpoint)));
        Ok(Box::new(endpoint))
    }

    fn byte_streams(&self) -> Option<Arc<dyn ByteStreams>> {
        Some(Arc::new(self.streams.clone()))
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        let mut undeliverable = std::mem::take(&mut *self.shared.undeliverable.lock().unwrap());
        let unserved = self.streams.take_unserved().into_iter();
        undeliverable.extend(unserved.map(|(src, dst)| UndeliveredPacket {
            raw: Vec::new(),
            src,
            dst,
            timestamp_ms: now_ms(),
        }));
        undeliverable
    }

    fn stream_counters(&self) -> Vec<(SocketAddr, StreamCounters)> {
        let binds = self.stream_binds.lock().unwrap();
        binds.iter().map(|bind| (bind.local_addr(), bind.counters())).collect()
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        Some(self.shared.transit_delay_ms)
    }

    fn in_flight(&self) -> i64 {
        self.shared.in_flight.load(Ordering::Relaxed) + self.streams.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.shared.in_flight.fetch_add(delta, Ordering::Relaxed);
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        let binds = self.stream_binds.lock().unwrap();
        let streams = binds.iter().map(|bind| (bind.local_addr(), bind.queue_depth()));
        self.shared
            .routing
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(addr, route)| route.endpoints().map(|b| (*addr, b.queue.depth())))
            .chain(streams)
            .collect()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        while self.in_flight() > 0 {
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

type BoxFut = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Deliver one datagram into the destination endpoint's queue, applying its
/// pre-ingress hook. Boxed-recursive because the `Reply` branch spawns a
/// follow-up `deliver` (reply travels dst→src after another transit hop).
fn deliver(shared: Arc<SimShared>, raw: Vec<u8>, src: SocketAddr, dst: SocketAddr) -> BoxFut {
    Box::pin(async move {
        let target = {
            let routing = shared.routing.lock().unwrap();
            routing.get(&dst).and_then(|r| r.target(src)).map(|b| {
                (b.queue.clone(), b.counters.clone(), b.pre_ingress.clone(), b.clock.clone())
            })
        };
        let (queue, counters, pre, clock) = match target {
            Some(t) => t,
            None => {
                shared.undeliverable.lock().unwrap().push(UndeliveredPacket {
                    raw,
                    src,
                    dst,
                    timestamp_ms: now_ms(),
                });
                return;
            }
        };

        let load = queue.load();
        let mut arrival = Arrival::new(Bytes::from(raw));
        match crate::pre_ingress::judge(pre.as_ref(), &mut arrival, src, load, &counters) {
            PreIngressAction::Drop | PreIngressAction::Close => {
                counters.pre_ingress_dropped.fetch_add(1, Ordering::Relaxed);
            }
            PreIngressAction::Reply { datagram, to } => {
                counters.pre_ingress_replies.fetch_add(1, Ordering::Relaxed);
                shared.in_flight.fetch_add(1, Ordering::Relaxed);
                let shared2 = shared.clone();
                let delay = shared.transit_delay_ms;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    deliver(shared2.clone(), datagram, dst, to).await;
                    shared2.in_flight.fetch_sub(1, Ordering::Relaxed);
                });
            }
            action @ (PreIngressAction::Accept | PreIngressAction::AcceptAhead) => {
                let pkt = arrival.into_packet(src, clock.now_ms().max(0) as u64);
                if queue.offer_as(&action, pkt) {
                    counters.enqueued.fetch_add(1, Ordering::Relaxed);
                } else {
                    counters.tail_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    })
}

struct SimEndpoint {
    addr: SocketAddr,
    /// This endpoint's slot when `addr` is a shared address.
    member: Option<usize>,
    queue: Arc<PacketQueue>,
    counters: Arc<Counters>,
    queue_max: usize,
    shared: Arc<SimShared>,
    /// Told of each datagram of this endpoint the fabric loses.
    send_tap: OnceLock<SendTap>,
}

#[async_trait]
impl UdpEndpoint for SimEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        // Past the largest payload of its family a real socket refuses the send.
        let max = sip_net::max_udp_payload(dst);
        if buf.len() > max {
            return Err(SendError {
                message: format!("datagram of {} bytes exceeds {max}", buf.len()),
                kind: sip_net::SendErrorKind::MessageTooLong,
            });
        }
        if let Some(fault) = &self.shared.send_fault {
            if let Some(reason) = fault(self.addr, dst) {
                return Err(SendError::stated(reason));
            }
        }
        let src = self.addr;
        let fate = self.shared.send_fate.as_ref().map_or(Fate::Deliver, |f| f(src, dst, buf));
        let transit = Duration::from_millis(self.shared.transit_delay_ms);
        let delay = match fate {
            Fate::Deliver => transit,
            Fate::Late(extra) => transit + extra,
            Fate::Lose => {
                self.send_tap.get().inspect(|tap| tap(buf, dst, SendNote::LossModel));
                return Ok(());
            }
        };
        self.shared.in_flight.fetch_add(1, Ordering::Relaxed);
        let shared = self.shared.clone();
        let raw = buf.to_vec();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            deliver(shared.clone(), raw, src, dst).await;
            shared.in_flight.fetch_sub(1, Ordering::Relaxed);
        });
        Ok(())
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.queue.take().await
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.queue.poll()
    }

    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.queue.peek_all()
    }

    fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    fn queue_depth(&self) -> usize {
        self.queue.depth()
    }

    fn queue_wait(&self) -> Duration {
        self.queue.wait()
    }

    /// Read on the clock the fabric's route holds and stamps this bind's
    /// arrivals on; the route lasts as long as the endpoint.
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        let routing = self.shared.routing.lock().unwrap();
        let bound = routing.get(&self.addr).and_then(|route| route.bound(self.member));
        let clock = &bound.expect("an endpoint is routed until it drops").clock;
        sip_net::types::arrival_age(arrival_ms, clock)
    }

    fn queue_max(&self) -> usize {
        self.queue_max
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.counters.snapshot()
    }

    fn install_recv_tap(&self, tap: crate::types::RecvTap) -> bool {
        self.queue.install_tap(tap);
        true
    }

    fn install_send_tap(&self, tap: SendTap) -> bool {
        let _ = self.send_tap.set(tap);
        true
    }
}

impl Drop for SimEndpoint {
    fn drop(&mut self) {
        let mut routing = self.shared.routing.lock().unwrap();
        match (self.member, routing.get_mut(&self.addr)) {
            (Some(slot), Some(Route::Shared { members, .. })) => members[slot] = None,
            _ => {
                routing.remove(&self.addr);
            }
        }
        drop(routing);
        self.queue.close();
    }
}
