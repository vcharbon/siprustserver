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
//!
//! Several machines may listen at one address, which the network leads to one of them
//! ([`SimulatedStreams::share_address`], [`lead`](SimulatedStreams::lead)). Each is known by
//! the handle it listens and dials with ([`SimulatedStreams::of_one_endpoint`]): one the
//! address is not led to gets no answer to what it dials from there.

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
use pipe::{Pipe, Unread};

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

type Accepted = (Box<dyn CountedStream>, Ends);

/// Who listens and dials with one handle; 0 is every handle nobody told apart.
type Holder = u32;

/// One listener of an address.
#[derive(Clone)]
struct Listens {
    accepted: mpsc::UnboundedSender<Accepted>,
    holder: Holder,
    /// How long its ends wait for an acknowledgement, where it is not the network's.
    within: Option<Duration>,
}

/// One connection: the end that dialled, then the one that accepted.
struct Joined {
    ends: [SocketAddr; 2],
    holders: [Holder; 2],
    /// What each end writes.
    writes: [Weak<Pipe>; 2],
}

impl Joined {
    fn joins(&self, a: SocketAddr, b: SocketAddr) -> bool {
        self.ends == [a, b] || self.ends == [b, a]
    }

    fn pipes(&self) -> impl Iterator<Item = Arc<Pipe>> + '_ {
        self.writes.iter().filter_map(Weak::upgrade)
    }

    /// Nothing crosses it any more. The peer of its end in place `own` reads a reset, and
    /// that end learns nothing but by its probes, `idle_dead_within` later.
    fn cut_off(&self, own: usize, idle_dead_within: Option<Duration>) {
        self.pipes().for_each(|pipe| pipe.stall());
        self.writes[own].upgrade().into_iter().for_each(|pipe| pipe.reset());
        self.is_found_dead(own, idle_dead_within);
    }

    /// What the peer of its end in place `own` sends, acknowledgements included, reaches a
    /// machine that knows nothing of it and answers with a reset. What that end sends still
    /// arrives. Answers the way its peer reads.
    fn led_away(&self, own: usize, idle_dead_within: Option<Duration>) -> Option<Arc<Pipe>> {
        let [writes, reads] = [own, 1 - own].map(|way| self.writes[way].upgrade());
        let (writes, reads) = (writes?, reads?);
        writes.is_answered_elsewhere_from_now();
        if let Unread { in_flight: Some(due), .. } = reads.leave() {
            writes.abort(due, &reads);
        }
        self.is_found_dead(own, idle_dead_within);
        Some(writes)
    }

    /// Its end in place `own` learns nothing but by its probes, `idle_dead_within` later.
    fn is_found_dead(&self, own: usize, idle_dead_within: Option<Duration>) {
        let Some(within) = idle_dead_within else { return };
        let [writes, reads] = [own, 1 - own].map(|way| self.writes[way].clone());
        tokio::spawn(async move {
            tokio::time::sleep(within).await;
            let (Some(writes), Some(reads)) = (writes.upgrade(), reads.upgrade()) else { return };
            if writes.unacknowledged() == 0 {
                writes.give_up_writing();
                reads.give_up_reading();
            }
        });
    }
}

/// The far end of a connection whose holder no longer has its address.
pub struct LedAway {
    pub peer: SocketAddr,
    reads: Arc<Pipe>,
}

impl LedAway {
    /// Waits until that end was told that its connection is over.
    pub async fn is_told(self) {
        self.reads.until_over().await;
    }
}

#[derive(Default)]
struct Fabric {
    /// The listeners of an address, by place: one, but where it is shared.
    listeners: HashMap<SocketAddr, Vec<Option<Listens>>>,
    shared: HashMap<SocketAddr, FlowPick>,
    /// The transit between two addresses, where it is not the network's.
    delays: HashMap<(SocketAddr, SocketAddr), Duration>,
    unacknowledged_within: Option<Duration>,
    idle_dead_within: Option<Duration>,
    dials: HashMap<SocketAddr, Dial>,
    connections: Vec<Joined>,
    holders: Holder,
    dialling: Dialling,
    cutting: Option<Cutting>,
    timed_as_datagrams: bool,
    handshakes_at_once: bool,
    /// Each dial that met no listener, from and to.
    unserved: Vec<(SocketAddr, SocketAddr)>,
    opened: u16,
}

impl Fabric {
    /// The listener a dial of `to` from `from` reaches.
    fn listener(&self, from: SocketAddr, to: SocketAddr) -> Option<Listens> {
        let place = self.shared.get(&to).map_or(0, |pick| pick(from));
        self.listeners.get(&to)?.get(place)?.clone()
    }

    /// Whether what `to` answers to `holder`, which dials it from `from`, reaches another.
    fn answers_another(&self, holder: Holder, from: SocketAddr, to: SocketAddr) -> bool {
        let led_to = |listens: Listens| listens.holder;
        self.shared.contains_key(&from) && self.listener(to, from).map(led_to) != Some(holder)
    }
}

/// The connections of a simulated network. A clone shares them.
#[derive(Clone)]
pub struct SimulatedStreams {
    fabric: Arc<Mutex<Fabric>>,
    transit: Duration,
    awaited: Arc<AtomicI64>,
    holder: Holder,
    within: Option<Duration>,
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
        let (fabric, awaited) = (Arc::default(), Arc::default());
        Self { fabric, transit, awaited, holder: 0, within: None }
    }

    /// A handle for one endpoint, told apart from every other at an address they share.
    pub fn of_one_endpoint(&self) -> Self {
        let mut fabric = self.lock();
        fabric.holders += 1;
        Self { holder: fabric.holders, ..self.clone() }
    }

    /// A handle whose own ends give a connection up at `within`, whatever
    /// [`unacknowledged_within`](Self::unacknowledged_within) says.
    pub fn giving_up_after(&self, within: Duration) -> Self {
        Self { within: Some(within), ..self.clone() }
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
        let fabric = self.lock();
        fabric.connections.iter().filter(|c| c.joins(a, b)).flat_map(Joined::pipes).collect()
    }

    /// Every later connection is given up by the end whose bytes stay
    /// unacknowledged, or find no room, for `within` (`TCP_USER_TIMEOUT`). None
    /// is by default.
    pub fn unacknowledged_within(&self, within: Duration) {
        self.lock().unacknowledged_within = Some(within);
    }

    /// An end whose connection is cut off by [`lead`](Self::lead) gives it up after
    /// `within` with nothing of its own on the way: its kernel's probes go unanswered.
    /// None does by default.
    pub fn idle_dead_within(&self, within: Duration) {
        self.lock().idle_dead_within = Some(within);
    }

    /// The bytes `from` wrote to `to` on their newest connection that nothing
    /// acknowledged, for as long as either end holds it, failed or not.
    pub fn unacknowledged(&self, from: SocketAddr, to: SocketAddr) -> usize {
        let written = |joined: &Joined| {
            let own = usize::from(joined.ends != [from, to]);
            joined.joins(from, to).then(|| joined.writes[own].upgrade()).flatten()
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

    /// Lead `addr`, a shared address, to its listener in `place` from now on, as routers do
    /// once another machine takes it: a later dial reaches that one. The connections any
    /// other holds at `addr` are cut off: their far ends read a reset, as from a machine
    /// that knows nothing of them, and their holders learn nothing but by
    /// [`idle_dead_within`](Self::idle_dead_within). Answers those far ends.
    pub fn lead(&self, addr: SocketAddr, place: usize) -> Vec<SocketAddr> {
        self.lead_with(addr, place, |joined, own, within| {
            joined.cut_off(own, within);
            Some(joined.ends[1 - own])
        })
    }

    /// [`lead`](Self::lead), told to nobody: the far end of a connection there reads the end
    /// or a reset once it wrote something, or once something its holder wrote or closed with
    /// arrives, what arrived being read first. Answers those far ends.
    pub fn lead_unannounced(&self, addr: SocketAddr, place: usize) -> Vec<LedAway> {
        self.lead_with(addr, place, |joined, own, within| {
            let reads = joined.led_away(own, within)?;
            Some(LedAway { peer: joined.ends[1 - own], reads })
        })
    }

    /// Leads `addr` to `place`, and `cuts` the end, by its place, of each live connection
    /// another holds there.
    fn lead_with<T>(
        &self,
        addr: SocketAddr,
        place: usize,
        cuts: impl Fn(&Joined, usize, Option<Duration>) -> Option<T>,
    ) -> Vec<T> {
        let mut fabric = self.lock();
        assert!(fabric.shared.contains_key(&addr), "{addr} is one listener's");
        fabric.shared.insert(addr, Arc::new(move |_| place));
        let holder = fabric.listener(addr, addr).map(|listens| listens.holder);
        let mut cut_off = Vec::new();
        for joined in &fabric.connections {
            let is_cut = |own: &usize| {
                let lives = joined.pipes().next().is_some();
                lives && joined.ends[*own] == addr && Some(joined.holders[*own]) != holder
            };
            for own in [0, 1].into_iter().filter(is_cut) {
                cut_off.extend(cuts(joined, own, fabric.idle_dead_within));
            }
        }
        cut_off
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
        places[free] = Some(Listens { accepted, holder: self.holder, within: self.within });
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
        if dial == Dial::Unanswered || self.lock().answers_another(self.holder, from, to) {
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
        let Some(listens) = fabric.listener(from, to) else {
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
        fabric.connections.retain(|joined| joined.pipes().next().is_some());
        fabric.connections.push(Joined {
            ends: [from, to],
            holders: [self.holder, listens.holder],
            writes: [Arc::downgrade(&out), Arc::downgrade(&back)],
        });
        let ends = Ends { local: to, peer: from };
        let of_all = fabric.unacknowledged_within;
        let theirs = SimStream::new(out.clone(), back.clone(), listens.within.or(of_all));
        listens.accepted.send((Box::new(theirs), ends)).ok()?;
        Some(SimStream::new(back, out, self.within.or(of_all)))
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
