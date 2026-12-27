//! Byte streams of the simulated fabric: connections that carry bytes in order
//! after the fabric's transit, cut and merged at any byte, as TCP does.
//!
//! A connection opens after two transits (the SYN and its answer), or at once
//! ([`SimulatedStreams::time_as_datagrams`]). By default
//! it leaves from the dialling listener's own address, so a peer is named by
//! the one address a test gave it; [`Dialling::Ephemeral`] plays a client whose
//! source port names nothing that listens, as behind a NAT.
//!
//! A test breaks connections by the two addresses of a pair
//! ([`SimulatedStreams::reset`], [`stall`](SimulatedStreams::stall)) and dials
//! by the address dialled ([`SimulatedStreams::set_dial`]). What is lost, and
//! what each end learns of it, is what a kernel's TCP gives: a reader takes all
//! that arrived before it reads an error, and a writer may ask what was never
//! acknowledged ([`SimulatedStreams::unacknowledged`]).

mod end;
mod pipe;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::stream::{ByteListener, ByteStream, ByteStreams, CountedStream, Ends};
use tokio::sync::mpsc;

use crate::simulated::FlowPick;
use end::SimStream;
use pipe::Pipe;

/// Where a dialled connection leaves from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Dialling {
    /// The dialling listener's address.
    #[default]
    ListenerAddress,
    /// The listener's IP address and a port used once.
    Ephemeral,
}

/// How bytes in flight come out of a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cutting {
    /// Each read takes some of what arrived, up to a length drawn from this
    /// seed: messages split and merge at any byte.
    Seeded(u64),
    /// Each read takes all that arrived.
    Whole,
}

/// What dialling an address meets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Dial {
    /// The listener there; a refusal where none listens.
    #[default]
    Answered,
    /// A refusal, a listener or not.
    Refused,
    /// No answer ever.
    Unanswered,
}

type Accepted = (ByteStream, Ends);

#[derive(Default)]
struct Fabric {
    /// The listeners of an address, by place: one, but where it is shared.
    listeners: HashMap<SocketAddr, Vec<Option<mpsc::UnboundedSender<Accepted>>>>,
    shared: HashMap<SocketAddr, FlowPick>,
    /// The transit between two addresses, where it is not the network's.
    delays: HashMap<(SocketAddr, SocketAddr), Duration>,
    unacknowledged_within: Option<Duration>,
    dials: HashMap<SocketAddr, Dial>,
    /// Both ways of each connection, by its two addresses.
    connections: Vec<(SocketAddr, SocketAddr, [Weak<Pipe>; 2])>,
    dialling: Dialling,
    cutting: Option<Cutting>,
    timed_as_datagrams: bool,
    handshakes_at_once: bool,
    /// Each dial that met no listener, from and to.
    unserved: Vec<(SocketAddr, SocketAddr)>,
    opened: u16,
}

/// The connections of a simulated network. A clone shares them.
#[derive(Clone)]
pub struct SimulatedStreams {
    fabric: Arc<Mutex<Fabric>>,
    transit: Duration,
    awaited: Arc<AtomicI64>,
}

/// A connection being opened, counted among what is in flight. Its first bytes
/// follow at once, so it counts for a moment more.
struct Opening(Arc<AtomicI64>);

impl Opening {
    fn new(awaited: Arc<AtomicI64>) -> Self {
        awaited.fetch_add(1, Ordering::Relaxed);
        Self(awaited)
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        let awaited = self.0.clone();
        let over = move || awaited.fetch_sub(1, Ordering::Relaxed);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn(async move {
                tokio::time::sleep(Duration::from_millis(1)).await;
                over();
            })),
            Err(_) => drop(over()),
        }
    }
}

impl SimulatedStreams {
    /// Streams whose bytes arrive `transit` after they are written.
    pub fn new(transit: Duration) -> Self {
        Self { fabric: Arc::default(), transit, awaited: Arc::default() }
    }

    /// How many pieces and connections are on their way: 0 once every byte
    /// written has been read or lost.
    pub fn in_flight(&self) -> i64 {
        self.awaited.load(Ordering::Relaxed)
    }

    /// Takes each dial so far that met no listener, from and to.
    pub(crate) fn take_unserved(&self) -> Vec<(SocketAddr, SocketAddr)> {
        std::mem::take(&mut self.lock().unserved)
    }

    fn lock(&self) -> MutexGuard<'_, Fabric> {
        self.fabric.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every later connection leaves from where `dialling` says.
    pub fn dial_from(&self, dialling: Dialling) {
        self.lock().dialling = dialling;
    }

    /// Every later connection is read as `cutting` says.
    pub fn cut(&self, cutting: Cutting) {
        self.lock().cutting = Some(cutting);
    }

    /// Every later connection opens with no transit and holds any number of
    /// bytes, so a scenario written for datagrams keeps its instants.
    pub fn time_as_datagrams(&self) {
        self.lock().timed_as_datagrams = true;
    }

    /// Every later connection carries its bytes at once until its
    /// [`handshake_over`](Self::handshake_over), so that one secured keeps the
    /// instants of one that is not.
    pub fn handshakes_at_once(&self) {
        self.lock().handshakes_at_once = true;
    }

    /// What is written from now on between `a` and `b` takes the transit.
    pub fn handshake_over(&self, a: SocketAddr, b: SocketAddr) {
        self.pipes(a, b).iter().for_each(|pipe| pipe.arrive_at_once(false));
    }

    /// Every later dial of `to` meets `dial`.
    pub fn set_dial(&self, to: SocketAddr, dial: Dial) {
        self.lock().dials.insert(to, dial);
    }

    fn pipes(&self, a: SocketAddr, b: SocketAddr) -> Vec<Arc<Pipe>> {
        let joins = |x: &SocketAddr, y: &SocketAddr| (*x, *y) == (a, b) || (*x, *y) == (b, a);
        let fabric = self.lock();
        let between = fabric.connections.iter().filter(|(x, y, _)| joins(x, y));
        between.flat_map(|(_, _, pipes)| pipes.iter().filter_map(Weak::upgrade)).collect()
    }

    /// Every later connection is given up by the end whose bytes stay
    /// unacknowledged, or find no room, for `within` (`TCP_USER_TIMEOUT`). None
    /// is by default.
    pub fn unacknowledged_within(&self, within: Duration) {
        self.lock().unacknowledged_within = Some(within);
    }

    /// The bytes `from` wrote to `to` on their newest connection that nothing
    /// acknowledged, for as long as either end holds it, failed or not.
    pub fn unacknowledged(&self, from: SocketAddr, to: SocketAddr) -> usize {
        let written = |(x, y, [out, back]): &(SocketAddr, SocketAddr, [Weak<Pipe>; 2])| {
            let pipe = if (*x, *y) == (from, to) {
                out
            } else if (*y, *x) == (from, to) {
                back
            } else {
                return None;
            };
            pipe.upgrade()
        };
        let newest = self.lock().connections.iter().rev().find_map(written);
        newest.map_or(0, |pipe| pipe.unacknowledged())
    }

    /// What is written from now on between `a` and `b` takes `transit`, on the
    /// connections open now and on later ones, which open as slowly.
    pub fn delay(&self, a: SocketAddr, b: SocketAddr, transit: Duration) {
        self.lock().delays.extend([((a, b), transit), ((b, a), transit)]);
        self.pipes(a, b).iter().for_each(|pipe| pipe.delay(transit));
    }

    /// Make `addr` an address several listeners serve: from now on each
    /// listener at it takes its lowest free place, and a dial from `src` reaches
    /// the one in place `pick(src)`, refused where none is. A connection stays
    /// with the listener that took it.
    pub fn share_address(&self, addr: SocketAddr, pick: FlowPick) {
        self.lock().shared.insert(addr, pick);
    }

    /// Break every connection between `a` and `b`: what was in flight is lost,
    /// and both ends read an error after what had arrived. Answers how many
    /// broke.
    pub fn reset(&self, a: SocketAddr, b: SocketAddr) -> usize {
        let pipes = self.pipes(a, b);
        pipes.iter().for_each(|pipe| pipe.reset());
        pipes.len() / 2
    }

    /// Lose from now on every byte between `a` and `b` on the connections open
    /// now, in silence: neither end learns of it, as when a NAT forgets a
    /// binding. Answers how many went silent.
    pub fn stall(&self, a: SocketAddr, b: SocketAddr) -> usize {
        let pipes = self.pipes(a, b);
        pipes.iter().for_each(|pipe| pipe.stall());
        pipes.len() / 2
    }
}

#[async_trait]
impl ByteStreams for SimulatedStreams {
    async fn listen(&self, addr: SocketAddr) -> io::Result<Box<dyn ByteListener>> {
        let (accepted, arrivals) = mpsc::unbounded_channel();
        let mut fabric = self.lock();
        let shared = fabric.shared.contains_key(&addr);
        let places = fabric.listeners.entry(addr).or_default();
        let free = places.iter().position(Option::is_none).unwrap_or(places.len());
        if free > 0 && !shared {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("{addr} is taken")));
        }
        places.resize(places.len().max(free + 1), None);
        places[free] = Some(accepted);
        let arrivals = tokio::sync::Mutex::new(arrivals);
        Ok(Box::new(SimListener { addr, place: free, arrivals, fabric: self.fabric.clone() }))
    }

    async fn connect(&self, from: SocketAddr, to: SocketAddr) -> io::Result<ByteStream> {
        Ok(Box::new(self.dial(from, to).await?))
    }

    async fn connect_counted(
        &self,
        from: SocketAddr,
        to: SocketAddr,
    ) -> io::Result<Box<dyn CountedStream>> {
        Ok(Box::new(self.dial(from, to).await?))
    }
}

impl SimulatedStreams {
    async fn dial(&self, from: SocketAddr, to: SocketAddr) -> io::Result<SimStream> {
        let dial = self.lock().dials.get(&to).copied().unwrap_or_default();
        if dial == Dial::Unanswered {
            std::future::pending::<()>().await;
        }
        let _opening = Opening::new(self.awaited.clone());
        if self.lock().timed_as_datagrams {
            let opened = (dial == Dial::Answered).then(|| self.open(from, to)).flatten();
            return opened.ok_or_else(|| io::ErrorKind::ConnectionRefused.into());
        }
        let transit = self.transit_between(from, to);
        tokio::time::sleep(transit).await;
        let opened = (dial == Dial::Answered).then(|| self.open(from, to)).flatten();
        tokio::time::sleep(transit).await;
        opened.ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionRefused))
    }

    fn transit_between(&self, a: SocketAddr, b: SocketAddr) -> Duration {
        self.lock().delays.get(&(a, b)).copied().unwrap_or(self.transit)
    }

    /// The dialler's end of a new connection to the listener at `to`, whose end
    /// it is handed; `None` where nothing listens.
    fn open(&self, from: SocketAddr, to: SocketAddr) -> Option<SimStream> {
        let transit = self.transit_between(from, to);
        let mut fabric = self.lock();
        let place = fabric.shared.get(&to).map_or(0, |pick| pick(from));
        let listener = fabric.listeners.get(&to).and_then(|places| places.get(place)?.clone());
        let Some(accepted) = listener else {
            fabric.unserved.push((from, to));
            return None;
        };
        fabric.opened = fabric.opened.wrapping_add(1);
        let nth = fabric.opened;
        let from = match fabric.dialling {
            Dialling::ListenerAddress => from,
            Dialling::Ephemeral => SocketAddr::new(from.ip(), 32_768 + nth % 28_000),
        };
        let seed = |way: u64| match fabric.cutting.unwrap_or(Cutting::Seeded(0)) {
            Cutting::Whole => None,
            Cutting::Seeded(seed) => Some(seed ^ (u64::from(nth) << 1 | way)),
        };
        let window = if fabric.timed_as_datagrams { usize::MAX } else { pipe::WINDOW };
        let way = |n| Pipe::new(transit, window, seed(n), self.awaited.clone());
        let out = Arc::new(way(0));
        let back = Arc::new(way(1));
        [&out, &back].iter().for_each(|pipe| pipe.arrive_at_once(fabric.handshakes_at_once));
        fabric.connections.retain(|(_, _, pipes)| pipes.iter().any(|p| p.strong_count() > 0));
        fabric.connections.push((from, to, [Arc::downgrade(&out), Arc::downgrade(&back)]));
        let ends = Ends { local: to, peer: from };
        let within = fabric.unacknowledged_within;
        let theirs = SimStream::new(out.clone(), back.clone(), within);
        accepted.send((Box::new(theirs), ends)).ok()?;
        Some(SimStream::new(back, out, within))
    }
}

struct SimListener {
    addr: SocketAddr,
    place: usize,
    arrivals: tokio::sync::Mutex<mpsc::UnboundedReceiver<Accepted>>,
    fabric: Arc<Mutex<Fabric>>,
}

#[async_trait]
impl ByteListener for SimListener {
    async fn accept(&self) -> io::Result<Accepted> {
        let accepted = self.arrivals.lock().await.recv().await;
        accepted.ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }

    fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for SimListener {
    fn drop(&mut self) {
        let mut fabric = self.fabric.lock().unwrap_or_else(PoisonError::into_inner);
        let places = fabric.listeners.get_mut(&self.addr);
        places.and_then(|places| places.get_mut(self.place)).into_iter().for_each(|p| *p = None);
    }
}
