//! When each connection of a party opened and ended, and how it ended: what tells a peer
//! that reconnected at once from one that was late.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

/// The most events kept: a run whose peers flap past it says how many it left out.
const KEPT: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Happened {
    /// Ready to carry SIP.
    Opened,
    /// The other end closed it cleanly.
    Closed,
    /// It broke: reset, or no word of the other end for too long.
    Broken,
    /// This side let it go.
    Dropped,
}

impl Happened {
    pub fn name(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Closed => "closed",
            Self::Broken => "broken",
            Self::Dropped => "dropped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionEvent {
    pub at_ms: i64,
    /// The party's address and port.
    pub from: SocketAddr,
    /// The address of the system under test.
    pub to: SocketAddr,
    pub happened: Happened,
}

#[derive(Default)]
struct Events {
    kept: Vec<ConnectionEvent>,
    left_out: u64,
}

pub struct ConnectionLog {
    clock: Clock,
    events: Mutex<Events>,
}

impl ConnectionLog {
    pub(super) fn new(clock: Clock) -> Self {
        Self { clock, events: Mutex::default() }
    }

    fn note(&self, ends: Ends, happened: Happened) {
        let at_ms = self.clock.now_ms();
        let event = ConnectionEvent { at_ms, from: ends.local, to: ends.peer, happened };
        let mut events = self.events.lock().expect("the events");
        if events.kept.len() < KEPT {
            events.kept.push(event);
        } else {
            events.left_out = events.left_out.saturating_add(1);
        }
    }

    /// The events so far, the first first, and how many more were left out.
    pub fn events(&self) -> (Vec<ConnectionEvent>, u64) {
        let events = self.events.lock().expect("the events");
        (events.kept.clone(), events.left_out)
    }
}

/// `inner`, each connection it secures noted.
pub(super) struct Noting {
    inner: Arc<dyn Securing>,
    log: Arc<ConnectionLog>,
}

impl Noting {
    pub fn new(inner: Arc<dyn Securing>, log: Arc<ConnectionLog>) -> Self {
        Self { inner, log }
    }

    fn noted(&self, secured: Secured, ends: Ends) -> Secured {
        self.log.note(ends, Happened::Opened);
        let log = self.log.clone();
        let stream = Noted { inner: secured.stream, log, ends, has_ended: false };
        Secured { stream: Box::new(stream), ..secured }
    }
}

#[async_trait]
impl Securing for Noting {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.inner.accept(stream, ends).await.map(|secured| self.noted(secured, ends))
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.inner.connect(stream, ends, to).await.map(|secured| self.noted(secured, ends))
    }

    fn transport(&self) -> Transport {
        self.inner.transport()
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        self.inner.expected(address)
    }

    fn named_by(&self, address: SocketAddr) -> Option<PeerName> {
        self.inner.named_by(address)
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        self.inner.places(peer)
    }

    fn knows(&self, address: IpAddr) -> bool {
        self.inner.knows(address)
    }

    fn own_ends_at(&self) -> Option<Duration> {
        self.inner.own_ends_at()
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        self.inner.kept()
    }
}

/// A connection whose end is noted, once.
struct Noted {
    inner: ByteStream,
    log: Arc<ConnectionLog>,
    ends: Ends,
    has_ended: bool,
}

impl Noted {
    fn end(&mut self, how: Happened) {
        if !std::mem::replace(&mut self.has_ended, true) {
            self.log.note(self.ends, how);
        }
    }

    fn seen<T>(&mut self, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(_)) = &polled {
            self.end(Happened::Broken);
        }
        polled
    }
}

impl Drop for Noted {
    fn drop(&mut self) {
        self.end(Happened::Dropped);
    }
}

impl AsyncRead for Noted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (held, room) = (buf.filled().len(), buf.remaining());
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && room > 0 && buf.filled().len() == held {
            self.end(Happened::Closed);
        }
        self.seen(polled)
    }
}

impl AsyncWrite for Noted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, bytes);
        self.seen(polled)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.seen(polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
