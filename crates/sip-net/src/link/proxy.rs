//! The proxy's end: one connection kept open to each worker, and an endpoint per
//! outside address that hands each message on in the name of the peer that sent it.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::Bytes;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};

use super::end::{bump, End, Inlet, LinkCounters};
use super::endpoint::{LinkEndpoint, Way, Whose};
use super::facts::{CameOn, GoesTo, OfTheLink, Outside};
use super::limits::LinkLimits;
use super::line::Line;
use super::outbox::{About, Given};
use super::word;
use crate::net::UdpEndpoint;
use crate::poison;
use crate::stream::{canonical, ByteStreams, CloseReason, CountedStream};
use crate::types::{Origin, PeerAt, Recipient, SendError, SendErrorKind, Sign, UdpPacket};

/// What a proxy opens its links with.
pub struct ProxyLinksOpts {
    /// The proxy's own address on the side of the workers.
    pub local: SocketAddr,
    /// The outside addresses, each with an endpoint of its own.
    pub outsides: Vec<Outside>,
    /// The workers, told again as they change.
    pub workers: watch::Receiver<Arc<[SocketAddr]>>,
    pub limits: LinkLimits,
    pub clock: Clock,
}

struct Shared {
    streams: Arc<dyn ByteStreams>,
    local: SocketAddr,
    end: End,
    serials: AtomicU32,
    signs: Vec<(Outside, Arc<Signs>)>,
    words: AtomicU32,
}

/// What shows that the network leads one outside address to this proxy.
#[derive(Default)]
struct Signs {
    /// When a connection last opened there, since this side closed those it had.
    opened: watch::Sender<Option<Instant>>,
    /// When a peer last opened one or wrote on one, since this side closed those it had.
    last: Mutex<Option<Instant>>,
}

impl Signs {
    fn note(&self, sign: Sign) {
        let now = (sign != Sign::Left).then(Instant::now);
        *poison::link(&self.last) = now;
        if sign != Sign::Heard {
            self.opened.send_replace(now);
        }
    }

    fn is_within(&self, time: Duration) -> bool {
        poison::link(&self.last).is_some_and(|last| last.elapsed() < time)
    }
}

/// Ends the links once dropped.
struct Own {
    shared: Arc<Shared>,
    keeping: JoinHandle<()>,
    telling: Vec<JoinHandle<()>>,
}

impl Drop for Own {
    fn drop(&mut self) {
        self.keeping.abort();
        self.telling.iter().for_each(JoinHandle::abort);
        self.shared.end.release();
    }
}

/// The links of a front proxy, one per worker, held as long as this or an endpoint
/// of it is.
#[derive(Clone)]
pub struct ProxyLinks(Arc<Own>);

impl ProxyLinks {
    /// Opens a link over `streams` to each worker `opts` states, and again each time it
    /// ends for as long as that worker is stated.
    pub fn open(streams: Arc<dyn ByteStreams>, opts: ProxyLinksOpts) -> Self {
        let ProxyLinksOpts { local, outsides, workers, limits, clock } = opts;
        let shared = Arc::new(Shared {
            streams,
            local,
            end: End::new(&outsides, limits, clock),
            serials: AtomicU32::new(1),
            signs: outsides.iter().map(|outside| (*outside, Arc::default())).collect(),
            words: AtomicU32::new(1),
        });
        let telling = shared.signs.iter().map(|(outside, signs)| {
            tokio::spawn(tell(shared.clone(), *outside, signs.opened.subscribe()))
        });
        let telling = telling.collect();
        let keeping = tokio::spawn(keep(shared.clone(), workers));
        Self(Arc::new(Own { shared, keeping, telling }))
    }

    /// Tells every worker, from here on, that this proxy holds the address `outside`, as a
    /// connection opens at `listener`, which listens there. One from that very address is of
    /// this node, whichever proxy the network leads it to, and tells nothing. `false` where
    /// `outside` is none of the links', or `listener` tells of no connection.
    pub fn tell_of(&self, outside: Outside, listener: &dyn UdpEndpoint) -> bool {
        let Some(signs) = self.0.shared.signs_at(outside).cloned() else { return false };
        let own = canonical(outside.address).ip();
        listener.install_peer_tap(Arc::new(move |peer, sign| {
            if sign == Sign::Left || peer.ip() != own || own.is_loopback() {
                signs.note(sign);
            }
        }))
    }

    /// The endpoint of each outside address, in the order stated: it sends to a worker
    /// by its address.
    pub fn endpoints(&self) -> Vec<Box<dyn UdpEndpoint>> {
        let endpoint = |inlet: &Arc<Inlet>| -> Box<dyn UdpEndpoint> {
            Box::new(LinkEndpoint { inlet: inlet.clone(), way: self.0.clone() })
        };
        self.0.shared.end.inlets().iter().map(endpoint).collect()
    }

    /// Whether the link of the worker at `address` is open.
    pub fn serves(&self, address: SocketAddr) -> bool {
        self.0.shared.line_to(address).is_some()
    }

    pub fn counters(&self) -> LinkCounters {
        self.0.shared.end.counters()
    }
}

impl Shared {
    fn line_to(&self, worker: SocketAddr) -> Option<Arc<Line>> {
        let worker = canonical(worker);
        self.end.line(|line| line.far == worker)
    }

    /// Opens a connection to `worker`, within `at_most`.
    async fn open(
        &self,
        worker: SocketAddr,
        at_most: Duration,
    ) -> std::io::Result<Box<dyn CountedStream>> {
        let opening = self.streams.connect_counted(self.local, worker);
        let opened = timeout(at_most, opening).await;
        let opened = opened.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
        opened.inspect_err(|_| bump(&self.end.tally.unopened))
    }

    /// Carries the link of `worker` on `stream`, and on another as often as one breaks and
    /// the next opens at once, whose far machine takes a message again it may have had: the
    /// transactions of the worker absorb the copy (RFC 3261 §17.2). A connection that broke
    /// as soon as it opened is not followed by another.
    async fn serve(&self, mut stream: Box<dyn CountedStream>, worker: SocketAddr) {
        let serial = self.serials.fetch_add(1, Relaxed);
        let line = Arc::new(Line::new(serial, worker, &self.end.limits));
        if !self.end.hold(&line, usize::MAX) {
            return;
        }
        self.say_what_is_held(&line);
        let take_back = || self.take_back(&line);
        let _held = LetGo { end: &self.end, line: &line, take_back: &take_back };
        let limits = &self.end.limits;
        loop {
            let opened = Instant::now();
            let take = |message: Bytes| self.take(&line, message);
            let counted = |stream: &_| CountedStream::unacknowledged(AsRef::as_ref(stream));
            let ended = line.carry((stream, counted), limits, take, (take_back, || ())).await;
            if ended.reason == CloseReason::Framing {
                bump(&self.end.tally.misread);
            }
            if line.outbox.is_held() {
                tracing::info!(%worker, reason = ended.reason.label(), "a worker that left closed its link");
                return;
            }
            tracing::warn!(%worker, reason = ended.reason.label(), "the link to a worker broke");
            if !ended.may_resume || opened.elapsed() < limits.resumed_within {
                return;
            }
            line.outbox.rewind();
            let Ok(next) = self.open(worker, limits.resumed_within).await else { return };
            self.end.count_resumed();
            self.say_what_is_held(&line);
            stream = next;
        }
    }

    fn signs_at(&self, outside: Outside) -> Option<&Arc<Signs>> {
        self.signs.iter().find(|(stated, _)| *stated == outside).map(|(_, signs)| signs)
    }

    fn say_what_is_held(&self, line: &Line) {
        for (outside, signs) in &self.signs {
            let at = *signs.opened.borrow();
            if let Some(at) = at {
                self.say_held(line, (*outside, at));
            }
        }
    }

    /// Says on `line` that a connection opened at `outside` at `at`.
    fn say_held(&self, line: &Line, (outside, at): (Outside, Instant)) {
        let numbers = (line.serial, self.words.fetch_add(1, Relaxed));
        let ends = (self.local, line.far);
        let said = move || word::holds((outside, at.elapsed()), ends, numbers);
        line.outbox.say(About::Holding(outside), Box::new(said));
    }

    /// Gives each message `line` was given and its worker's machine may not have to the
    /// other owner of its call; with none, or no link to it, hands it back to the core, as
    /// if its worker said that it reached nobody, naming the peer that sent it.
    fn take_back(&self, line: &Line) {
        let another = |given: &Given| self.line_to(given.other?);
        let moved = self.end.take_back(line, another, |inlet, came: CameOn, message| {
            let sender = came.peer.map(|peer| {
                Box::new(PeerAt {
                    name: peer.name.clone(),
                    last_at: Some(peer.ends.peer),
                    or_on: Vec::new(),
                })
            });
            let packet = UdpPacket::unparsed(message, line.far, self.end.now_ms());
            let handed = came.handed.map(Box::new);
            inlet.give_back(UdpPacket { meant_for: sender, unreached: true, handed, ..packet });
        });
        self.end.tally.to_the_other.fetch_add(moved, Relaxed);
    }

    async fn take(&self, line: &Line, message: Bytes) {
        let Some((to, message)) = self.end.read::<GoesTo>(&message) else { return };
        match to.of_the_link {
            Some(OfTheLink::Leaving) => return self.let_leave(line, (to.outside, message)),
            Some(OfTheLink::Held { .. }) => return,
            None => {}
        }
        let packet = UdpPacket::unparsed(message, line.far, 0);
        let (meant_for, handed) = (to.peer.map(Box::new), to.handed.map(Box::new));
        let packet = UdpPacket { meant_for, handed, ..packet };
        if self.end.inlet(to.outside).is_none() {
            self.end.count_unserved(line, to.outside);
            let Some(any) = self.end.inlets().first() else { return };
            let told = UdpPacket { unreached: true, ..packet };
            return self.end.deliver(line, any.outside, told).await;
        }
        self.end.deliver(line, to.outside, packet).await;
    }
}

impl Shared {
    /// `line`'s worker asked for no more, by `asked`, which states `outside`.
    fn let_leave(&self, line: &Line, (outside, asked): (Outside, Bytes)) {
        if line.outbox.is_held() {
            return;
        }
        bump(&self.end.tally.left);
        let of_the_link = Some(OfTheLink::Leaving);
        let stated = CameOn::of_the_link(outside, of_the_link);
        let answer = move || word::answers(&stated, &asked);
        line.outbox.say(About::Leaving, Box::new(answer));
        line.outbox.hold();
    }
}

/// Lets go of a line once dropped, however its task ends, and takes back what its far end
/// may not have.
pub(super) struct LetGo<'a> {
    pub end: &'a End,
    pub line: &'a Line,
    pub take_back: &'a (dyn Fn() + Sync),
}

impl Drop for LetGo<'_> {
    fn drop(&mut self) {
        (self.take_back)();
        self.end.let_go(self.line);
    }
}

/// Says on every line that a connection opened at `outside`, as `opened` tells: at once,
/// and then no more than once in each [`settled_within`](LinkLimits::settled_within).
async fn tell(shared: Arc<Shared>, outside: Outside, mut opened: watch::Receiver<Option<Instant>>) {
    while opened.changed().await.is_ok() {
        let at = *opened.borrow_and_update();
        if let Some(at) = at {
            shared.end.lines().iter().for_each(|line| shared.say_held(line, (outside, at)));
        }
        sleep(shared.end.limits.settled_within).await;
    }
}

/// The task of one worker's link, ended once dropped, and the link with it.
struct Keeping(JoinHandle<()>);

impl Drop for Keeping {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn keep(shared: Arc<Shared>, mut workers: watch::Receiver<Arc<[SocketAddr]>>) {
    let mut kept: HashMap<SocketAddr, Keeping> = HashMap::new();
    loop {
        let wanted: HashSet<SocketAddr> =
            workers.borrow_and_update().iter().map(|worker| canonical(*worker)).collect();
        kept.retain(|worker, _| wanted.contains(worker));
        for worker in wanted {
            let keeping =
                || Keeping(tokio::spawn(stealable::run(keep_open(shared.clone(), worker))));
            kept.entry(worker).or_insert_with(keeping);
        }
        if workers.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn keep_open(shared: Arc<Shared>, worker: SocketAddr) {
    let limits = shared.end.limits;
    let mut is_told = false;
    loop {
        match shared.open(worker, limits.connect_within).await {
            Ok(stream) => {
                is_told = false;
                shared.serve(stream, worker).await;
            }
            Err(error) => {
                if !std::mem::replace(&mut is_told, true) {
                    tracing::warn!(%worker, from = %shared.local, %error,
                        "no link opens to a worker: tried again until one does");
                }
            }
        }
        sleep(limits.reopened_after).await;
    }
}

#[async_trait]
impl Way for Own {
    fn local(&self) -> SocketAddr {
        self.shared.local
    }

    fn clock(&self) -> &Clock {
        &self.shared.end.clock
    }

    fn send(
        &self,
        buf: &[u8],
        outside: Outside,
        dst: SocketAddr,
        whose: Whose<'_>,
    ) -> Result<(), SendError> {
        let (origin, other) = match whose {
            Whose::Of(origin, other) => (origin, other),
            Whose::To(_) => (Origin::Nobody, None),
        };
        let end = &self.shared.end;
        let of_nobody = CameOn::of_the_link(outside, None);
        let facts = match origin {
            Origin::Peer(peer) => CameOn { peer: Some(peer.clone()), ..of_nobody },
            Origin::InZone(zone) => CameOn { zone: Some(zone.clone()), ..of_nobody },
            Origin::Unreached => CameOn { unreached: true, ..of_nobody },
            Origin::Nobody => of_nobody,
            Origin::Elsewhere(handed) => {
                let signs = self.shared.signs_at(outside);
                if signs.is_none_or(|signs| signs.is_within(end.limits.held_within)) {
                    let message = "the outside address is led here".to_string();
                    return Err(SendError { message, kind: SendErrorKind::NotConnected });
                }
                CameOn { handed: Some(handed.clone()), ..of_nobody }
            }
        };
        let is_for_any = facts.handed.is_some();
        let its_own = || Some((self.shared.line_to(dst)?, other));
        let of_the_other = || Some((self.shared.line_to(other?)?, None));
        let any = || Some((end.line(|_| is_for_any)?, None));
        let taken = end.put(|| its_own().or_else(of_the_other).or_else(any), &facts, buf)?;
        if is_for_any {
            bump(&end.tally.handed);
        } else if taken.far != canonical(dst) {
            bump(&end.tally.to_the_other);
        }
        Ok(())
    }

    fn reached(&self, _: Outside, _: &Recipient) -> Option<SocketAddr> {
        None
    }
}
