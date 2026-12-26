//! The worker's end: it accepts the connections of the front proxies, and serves an
//! endpoint per outside address, which reads and sends as if the peers were connected
//! to it. The source of what it reads is the proxy, as over UDP.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_clock::Clock;
use sip_message::{Bytes, Transport};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::end::{bump, End, Inlet, LinkCounters, LinkLimits};
use super::endpoint::{LinkEndpoint, Way, Whose};
use super::envelope::{CameOn, Facts, GoesTo, Greeting, Outside, Welcome};
use super::line::Line;
use super::proxy::LetGo;
use crate::net::UdpEndpoint;
use crate::poison;
use crate::stream::{
    canonical, ByteListener, ByteStream, ByteStreams, CloseReason, Ends, PeerKey, PeerKeys,
    PeerName,
};
use crate::types::{ConnectionId, PeerAt, Recipient, SendError, SendErrorKind, UdpPacket};

/// The wait after a failed accept, so that a lasting failure does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(10);

/// Whether an address may be a front proxy's.
pub type MayBeProxy = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// What a worker serves its links with.
pub struct WorkerLinksOpts {
    /// The worker's own address: where the proxies reach it.
    pub local: SocketAddr,
    /// The outside addresses, each with an endpoint of its own.
    pub outsides: Vec<Outside>,
    /// What a link says of a peer is believed, so a connection from any other address is
    /// closed unread.
    pub may_be_proxy: MayBeProxy,
    /// Drawn anew each time the worker starts.
    pub incarnation: String,
    /// Whether the worker takes calls, told again as it changes.
    pub ready: watch::Receiver<bool>,
    pub limits: LinkLimits,
    pub clock: Clock,
}

struct Shared {
    local: SocketAddr,
    may_be_proxy: MayBeProxy,
    incarnation: String,
    ready: watch::Receiver<bool>,
    end: End<Greeting>,
    serials: AtomicU32,
    keys: PeerKeys,
    /// The name of each peer heard, by its key: an answer names a connection, and so
    /// its peer.
    named: Mutex<HashMap<PeerKey, PeerName>>,
}

struct Own {
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
}

impl Drop for Own {
    fn drop(&mut self) {
        self.accepting.abort();
        self.shared.end.release();
    }
}

/// The links of a worker, held as long as this or an endpoint of it is.
#[derive(Clone)]
pub struct WorkerLinks(Arc<Own>);

impl WorkerLinks {
    pub async fn listen(
        streams: Arc<dyn ByteStreams>,
        opts: WorkerLinksOpts,
    ) -> std::io::Result<Self> {
        let listener = streams.listen(opts.local).await?;
        let shared = Arc::new(Shared {
            local: listener.local_addr(),
            may_be_proxy: opts.may_be_proxy,
            incarnation: opts.incarnation,
            ready: opts.ready,
            end: End::new(&opts.outsides, opts.limits, opts.clock),
            serials: AtomicU32::default(),
            keys: PeerKeys::default(),
            named: Mutex::default(),
        });
        let accepting = tokio::spawn(accept(shared.clone(), listener));
        Ok(Self(Arc::new(Own { shared, accepting })))
    }

    /// The endpoint of each outside address, in the order stated. The address a message
    /// is sent to is not read: it goes to a proxy that holds that outside address.
    pub fn endpoints(&self) -> Vec<Box<dyn UdpEndpoint>> {
        let endpoint = |inlet: &Arc<Inlet>| -> Box<dyn UdpEndpoint> {
            Box::new(LinkEndpoint { inlet: inlet.clone(), way: self.0.clone() })
        };
        self.0.shared.end.inlets().iter().map(endpoint).collect()
    }

    pub fn counters(&self) -> LinkCounters {
        self.0.shared.end.counters()
    }
}

async fn accept(shared: Arc<Shared>, listener: Box<dyn ByteListener>) {
    loop {
        let Ok((stream, Ends { peer, .. })) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_PAUSE).await;
            continue;
        };
        let proxy = canonical(peer);
        if !(shared.may_be_proxy)(proxy.ip()) {
            bump(&shared.end.tally.turned_away);
            tracing::warn!(from = %proxy, "a link from an address that is no front proxy's");
            continue;
        }
        let shared = shared.clone();
        tokio::spawn(async move { shared.serve(stream, proxy).await });
    }
}

impl Shared {
    async fn serve(&self, stream: ByteStream, proxy: SocketAddr) {
        let serial = self.serials.fetch_add(1, Relaxed);
        let line = Arc::new(Line::new(serial, proxy, &self.end.limits));
        if !self.end.hold(&line) {
            return bump(&self.end.tally.turned_away);
        }
        let _held = LetGo { end: &self.end, line: &line };
        let take = |facts, message| self.take(&line, facts, message);
        let ended = tokio::select! {
            ended = line.carry(stream, &self.end.limits, take) => ended,
            () = self.tell_ready(&line) => CloseReason::Released,
        };
        if ended == CloseReason::Framing {
            bump(&self.end.tally.misread);
        }
        tracing::warn!(%proxy, reason = ended.label(), "the link of a front proxy ended");
    }

    /// Says on `line` each change of whether this worker takes calls.
    async fn tell_ready(&self, line: &Line<Greeting>) {
        let mut ready = self.ready.clone();
        ready.mark_unchanged();
        while ready.changed().await.is_ok() {
            if line.has_said(|_| true) {
                self.welcome(line);
            }
        }
        std::future::pending::<()>().await;
    }

    fn welcome(&self, line: &Line<Greeting>) {
        let incarnation = self.incarnation.clone();
        let welcome = Welcome { incarnation, is_ready: *self.ready.borrow() };
        if let Ok(envelope) = Facts::Welcome(welcome).around(&[]) {
            let _ = line.outbox.push(envelope);
        }
    }

    fn take(&self, line: &Line<Greeting>, facts: Facts, message: Bytes) -> Result<(), CloseReason> {
        match facts {
            Facts::Greeting(greeting) => {
                *poison::link(&line.said) = Some(greeting);
                self.welcome(line);
                Ok(())
            }
            Facts::CameOn(came)
                if line.has_said(|greeting| greeting.holds.contains(&came.outside)) =>
            {
                self.deliver(line, came, message);
                Ok(())
            }
            Facts::CameOn(_) | Facts::Welcome(_) | Facts::GoesTo(_) => Err(CloseReason::Framing),
        }
    }

    fn deliver(&self, line: &Line<Greeting>, came: CameOn, message: Bytes) {
        let key = came.peer.as_ref().map(|peer| {
            let key = self.keys.of(&peer.name);
            poison::link(&self.named).entry(key).or_insert_with(|| peer.name.clone());
            key
        });
        let connection = Some(ConnectionId::of_peer(u64::from(line.serial), key));
        let packet = UdpPacket::unparsed(message, line.far, 0);
        self.end.deliver(came.outside, UdpPacket { connection, peer: came.peer, ..packet });
    }

    /// A line to a proxy that holds `outside`: the one of `connection` where it is still
    /// open, else the most recent.
    fn line_for(
        &self,
        outside: Outside,
        connection: Option<ConnectionId>,
    ) -> Option<Arc<Line<Greeting>>> {
        let holds = |line: &Line<Greeting>| line.has_said(|said| said.holds.contains(&outside));
        let its_own = connection.and_then(|connection| {
            self.end.line(|line| u64::from(line.serial) == connection.number() && holds(line))
        });
        its_own.or_else(|| self.end.line(holds))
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
        _: SocketAddr,
        whose: Whose<'_>,
    ) -> Result<(), SendError> {
        let (peer, connection) = match whose {
            Whose::To(Recipient::Peer(peer)) => (Some(peer.clone()), None),
            Whose::To(Recipient::Connection(connection)) => {
                let named = poison::link(&self.shared.named);
                let name = connection.peer().and_then(|key| named.get(&key).cloned());
                (name.map(PeerAt::from), Some(*connection))
            }
            Whose::Nobody | Whose::From(_) => (None, None),
        };
        if peer.is_some() != (outside.transport == Transport::Tls) {
            bump(&self.shared.end.tally.unsent);
            let message = "peers are named over TLS, and there alone".to_string();
            return Err(SendError { message, kind: SendErrorKind::NotConnected });
        }
        let facts = Facts::GoesTo(GoesTo { outside, peer });
        self.shared.end.put(self.shared.line_for(outside, connection), &facts, buf)
    }

    fn reached(&self, outside: Outside, recipient: &Recipient) -> Option<SocketAddr> {
        let connection = match recipient {
            Recipient::Connection(connection) => Some(*connection),
            Recipient::Peer(_) => None,
        };
        self.shared.line_for(outside, connection).map(|line| line.far)
    }
}
