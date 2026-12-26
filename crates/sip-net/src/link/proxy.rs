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

use super::end::{bump, End, Inlet, LinkCounters, LinkLimits};
use super::endpoint::{LinkEndpoint, Way, Whose};
use super::envelope::{CameOn, Facts, Greeting, Outside, Welcome};
use super::line::Line;
use crate::net::UdpEndpoint;
use crate::poison;
use crate::stream::{canonical, ByteStream, ByteStreams, CloseReason};
use crate::types::{Recipient, SendError, UdpPacket};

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
    greeting: Greeting,
    end: End<Welcome>,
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
            greeting: Greeting { holds: outsides },
            serials: AtomicU32::default(),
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

    /// Whether the worker at `address` takes calls on its link now.
    pub fn serves(&self, address: SocketAddr) -> bool {
        self.0.shared.line_to(address).is_some()
    }

    pub fn counters(&self) -> LinkCounters {
        self.0.shared.end.counters()
    }
}

impl Shared {
    /// The line to `worker` once it said it is ready.
    fn line_to(&self, worker: SocketAddr) -> Option<Arc<Line<Welcome>>> {
        let worker = canonical(worker);
        self.end.line(|line| line.far == worker && line.has_said(|welcome| welcome.is_ready))
    }

    async fn serve(&self, stream: ByteStream, worker: SocketAddr) {
        let serial = self.serials.fetch_add(1, Relaxed);
        let line = Arc::new(Line::new(serial, worker, &self.end.limits));
        let greeting = Facts::Greeting(self.greeting.clone()).around(&[]);
        if greeting.map(|greeting| line.outbox.push(greeting)).is_err() || !self.end.hold(&line) {
            return;
        }
        let _held = LetGo { end: &self.end, line: &line };
        let take = |facts, message| self.take(&line, facts, message);
        let ended = line.carry(stream, &self.end.limits, take).await;
        if ended == CloseReason::Framing {
            bump(&self.end.tally.misread);
        }
        tracing::warn!(%worker, reason = ended.label(), "the link to a worker ended");
    }

    fn take(&self, line: &Line<Welcome>, facts: Facts, message: Bytes) -> Result<(), CloseReason> {
        match facts {
            Facts::Welcome(welcome) => {
                *poison::link(&line.said) = Some(welcome);
                Ok(())
            }
            Facts::GoesTo(to) => {
                let packet = UdpPacket::unparsed(message, line.far, 0);
                self.end
                    .deliver(to.outside, UdpPacket { meant_for: to.peer.map(Box::new), ..packet });
                Ok(())
            }
            Facts::Greeting(_) | Facts::CameOn(_) => Err(CloseReason::Framing),
        }
    }
}

/// Lets go of a line once dropped, however its task ends.
pub(super) struct LetGo<'a, Said> {
    pub end: &'a End<Said>,
    pub line: &'a Line<Said>,
}

impl<Said> Drop for LetGo<'_, Said> {
    fn drop(&mut self) {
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
    loop {
        let opening = shared.streams.connect(shared.local, worker);
        if let Ok(Ok(stream)) = timeout(limits.connect_within, opening).await {
            shared.serve(stream, worker).await;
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
        let peer = match whose {
            Whose::From(peer) => Some(peer.clone()),
            Whose::Nobody | Whose::To(_) => None,
        };
        let facts = Facts::CameOn(CameOn { outside, peer });
        self.shared.end.put(self.shared.line_to(dst), &facts, buf)
    }

    fn reached(&self, _: Outside, _: &Recipient) -> Option<SocketAddr> {
        None
    }
}
