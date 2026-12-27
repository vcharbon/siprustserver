//! The proxy's end: one connection kept open to each worker, and an endpoint per
//! outside address that hands each message on in the name of the peer that sent it.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::Arc;

use sip_clock::Clock;
use sip_message::Bytes;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::end::{bump, End, Inlet, LinkCounters};
use super::endpoint::{LinkEndpoint, Way, Whose};
use super::facts::{CameOn, GoesTo, Outside};
use super::limits::LinkLimits;
use super::line::Line;
use crate::net::UdpEndpoint;
use crate::stream::{canonical, ByteStream, ByteStreams, CloseReason};
use crate::types::{Origin, PeerAt, Recipient, SendError, UdpPacket};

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
}

/// Ends the links once dropped.
struct Own {
    shared: Arc<Shared>,
    keeping: JoinHandle<()>,
}

impl Drop for Own {
    fn drop(&mut self) {
        self.keeping.abort();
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
        });
        let keeping = tokio::spawn(keep(shared.clone(), workers));
        Self(Arc::new(Own { shared, keeping }))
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

    async fn serve(&self, stream: ByteStream, worker: SocketAddr) {
        let serial = self.serials.fetch_add(1, Relaxed);
        let line = Arc::new(Line::new(serial, worker, &self.end.limits));
        if !self.end.hold(&line, usize::MAX) {
            return;
        }
        let take_back = || self.take_back(&line);
        let _held = LetGo { end: &self.end, line: &line, take_back: &take_back };
        let take = |message: Bytes| self.take(&line, message);
        let ended = line.carry(stream, &self.end.limits, take, take_back).await;
        if ended == CloseReason::Framing {
            bump(&self.end.tally.misread);
        }
        tracing::warn!(%worker, reason = ended.label(), "the link to a worker ended");
    }

    /// Hands the core each message `line` did not write, as if its worker said that it
    /// reached nobody, naming the peer that sent it.
    fn take_back(&self, line: &Line) {
        self.end.take_back(line, |inlet, came: CameOn, message| {
            let sender = came.peer.map(|peer| {
                Box::new(PeerAt { name: peer.name.clone(), last_at: Some(peer.ends.peer) })
            });
            let packet = UdpPacket::unparsed(message, line.far, self.end.now_ms());
            inlet.give_back(UdpPacket { meant_for: sender, unreached: true, ..packet });
        });
    }

    async fn take(&self, line: &Line, message: Bytes) {
        let Some((to, message)) = self.end.read::<GoesTo>(&message) else { return };
        let packet = UdpPacket::unparsed(message, line.far, 0);
        let packet = UdpPacket { meant_for: to.peer.map(Box::new), ..packet };
        if self.end.inlet(to.outside).is_none() {
            self.end.count_unserved(line, to.outside);
            let Some(any) = self.end.inlets().first() else { return };
            let told = UdpPacket { unreached: true, ..packet };
            return self.end.deliver(line, any.outside, told).await;
        }
        self.end.deliver(line, to.outside, packet).await;
    }
}

/// Lets go of a line once dropped, however its task ends, and takes back what it did not
/// write.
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
            let keeping = || Keeping(tokio::spawn(keep_open(shared.clone(), worker)));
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
        let opening = shared.streams.connect(shared.local, worker);
        let opened = timeout(limits.connect_within, opening).await;
        match opened.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())) {
            Ok(stream) => {
                is_told = false;
                shared.serve(stream, worker).await;
            }
            Err(error) => {
                bump(&shared.end.tally.unopened);
                if !std::mem::replace(&mut is_told, true) {
                    tracing::warn!(%worker, from = %shared.local, %error,
                        "no link opens to a worker: tried again until one does");
                }
            }
        }
        sleep(limits.reopened_after).await;
    }
}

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
        let (peer, unreached) = match whose {
            Whose::Of(Origin::Peer(peer)) => (Some(peer.clone()), false),
            Whose::Of(Origin::Unreached) => (None, true),
            Whose::Of(Origin::Nobody) | Whose::To(_) => (None, false),
        };
        let facts = CameOn { outside, peer, unreached };
        self.shared.end.put(self.shared.line_to(dst), &facts, buf)
    }

    fn reached(&self, _: Outside, _: &Recipient) -> Option<SocketAddr> {
        None
    }
}
