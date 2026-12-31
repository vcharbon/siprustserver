//! A party's socket behind its path: what it sends crosses the chain and
//! leaves from its current public endpoint, and it reads from that one alone.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use sip_net::{SendError, SocketBuffers, UdpEndpoint, UdpEndpointCounters, UdpPacket};

use super::chain::Chain;
use super::Path;

/// The addresses datagrams left to, each with the public endpoint they left.
type Opened = Arc<Mutex<BTreeSet<(usize, SocketAddr)>>>;

/// One socket of a party behind a [`Path`], its public endpoints in the
/// order the translator's rebinds move through them; the last one stays.
pub struct PathEndpoint {
    path: Path,
    chain: Chain,
    public: Vec<Arc<dyn UdpEndpoint>>,
    first: Arc<dyn UdpEndpoint>,
    opened: Opened,
}

impl PathEndpoint {
    /// The socket at `first` behind `path`, `then` the public endpoints each
    /// rebind moves it to; `seed` makes its draws its own and the same on
    /// every run.
    pub fn new(
        path: &Path,
        first: Box<dyn UdpEndpoint>,
        then: Vec<Box<dyn UdpEndpoint>>,
        seed: u64,
    ) -> Self {
        let first: Arc<dyn UdpEndpoint> = Arc::from(first);
        let public = std::iter::once(first.clone()).chain(then.into_iter().map(Arc::from));
        Self {
            chain: Chain::new(&path.0.hops, seed),
            public: public.collect(),
            first,
            opened: Opened::default(),
            path: path.clone(),
        }
    }

    /// The public endpoint in use, and its place.
    fn current(&self) -> (usize, &Arc<dyn UdpEndpoint>) {
        let at = self.path.rebinds().min(self.public.len().saturating_sub(1));
        (at, self.public.get(at).unwrap_or(&self.first))
    }

    /// Whether the translator lets in what `src` sent to public endpoint
    /// `at`.
    fn enters(&self, at: usize, src: SocketAddr) -> bool {
        let opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        !self.path.0.filtered || opened.contains(&(at, src))
    }
}

async fn leave(
    (at, public): (usize, Arc<dyn UdpEndpoint>),
    opened: &Opened,
    buf: &[u8],
    dst: SocketAddr,
) -> Result<(), SendError> {
    opened.lock().unwrap_or_else(PoisonError::into_inner).insert((at, dst));
    public.send_to(buf, dst).await
}

#[async_trait]
impl UdpEndpoint for PathEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        if self.path.is_cut() {
            return Ok(());
        }
        let (at, public) = self.current();
        for took in self.chain.cross() {
            if took.is_zero() {
                leave((at, public.clone()), &self.opened, buf, dst).await?;
                continue;
            }
            let (public, opened, buf) = ((at, public.clone()), self.opened.clone(), buf.to_vec());
            tokio::spawn(async move {
                tokio::time::sleep(took).await;
                let _ = leave(public, &opened, &buf, dst).await;
            });
        }
        Ok(())
    }

    async fn close(&self) {
        for public in &self.public {
            public.close().await;
        }
    }

    async fn recv(&self) -> Option<UdpPacket> {
        loop {
            let rebound = self.path.0.rebound.notified();
            let (at, public) = self.current();
            tokio::select! {
                packet = public.recv() => match packet {
                    Some(packet) if !self.enters(at, packet.src) => {}
                    packet => return packet,
                },
                () = rebound => {}
            }
        }
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        let (at, public) = self.current();
        std::iter::from_fn(|| public.try_recv()).find(|packet| self.enters(at, packet.src))
    }

    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.current().1.peek_queued()
    }

    fn local_addr(&self) -> SocketAddr {
        self.current().1.local_addr()
    }

    fn queue_depth(&self) -> usize {
        self.current().1.queue_depth()
    }

    fn arrival_age(&self, arrival_ms: u64) -> std::time::Duration {
        self.current().1.arrival_age(arrival_ms)
    }

    fn queue_max(&self) -> usize {
        self.current().1.queue_max()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.current().1.counters()
    }

    fn socket_buffers(&self) -> Option<SocketBuffers> {
        self.current().1.socket_buffers()
    }
}
