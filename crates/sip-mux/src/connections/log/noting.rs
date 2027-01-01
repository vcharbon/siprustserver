//! What writes down the connections of a party: the seam it is secured through.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use sip_message::Transport;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

use super::{ConnectionLog, Happened, Whose};
use crate::connections::ConnectedParty;

/// What secures `party`, each connection noted, and each one opened to it refused where it
/// does not listen.
pub(in crate::connections) struct Noting {
    party: ConnectedParty,
    log: Arc<ConnectionLog>,
}

impl Noting {
    pub fn new(party: ConnectedParty, log: Arc<ConnectionLog>) -> Self {
        Self { party, log }
    }

    fn whose(&self, ends: Ends, is_own: bool) -> Whose {
        Whose { party: self.party.at, to: ends.peer, is_own }
    }

    fn noted(&self, secured: Secured, ends: Ends, is_own: bool) -> Secured {
        let whose = self.whose(ends, is_own);
        let log = self.log.clone();
        log.note(whose, Happened::Opened);
        let stream = Noted { inner: secured.stream, log, whose, has_ended: false };
        Secured { stream: Box::new(stream), ..secured }
    }
}

#[async_trait]
impl Securing for Noting {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        if !self.party.listens {
            self.log.note(self.whose(ends, false), Happened::Refused);
            return Err(Insecure::Unnamed);
        }
        let mut judging =
            Judging { log: &self.log, whose: self.whose(ends, false), why: Some(Insecure::Slow) };
        let secured = self.party.securing.accept(stream, ends).await;
        judging.why = secured.as_ref().err().copied();
        secured.map(|secured| self.noted(secured, ends, false))
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        let secured = self.party.securing.connect(stream, ends, to).await;
        if let Err(why) = &secured {
            self.log.failed(self.whose(ends, true), why.to_string());
        }
        secured.map(|secured| self.noted(secured, ends, true))
    }

    fn transport(&self) -> Transport {
        self.party.securing.transport()
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        self.party.securing.expected(address)
    }

    fn named_by(&self, address: SocketAddr) -> Option<PeerName> {
        self.party.securing.named_by(address)
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        self.party.securing.places(peer)
    }

    fn knows(&self, address: IpAddr) -> bool {
        self.party.securing.knows(address)
    }

    fn own_ends_at(&self) -> Option<Duration> {
        self.party.securing.own_ends_at()
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        self.party.securing.kept()
    }
}

/// A connection the other end opened, being secured. Dropped with no verdict, it took
/// longer than the endpoint gives one.
struct Judging<'a> {
    log: &'a ConnectionLog,
    whose: Whose,
    why: Option<Insecure>,
}

impl Drop for Judging<'_> {
    fn drop(&mut self) {
        if let Some(why) = self.why {
            self.log.not_secured(self.whose, why);
        }
    }
}

/// Whether `why` is the other end's ending a connection: over TLS with no word of it
/// first, or by a reset.
fn is_closed(why: &io::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    matches!(why.kind(), BrokenPipe | ConnectionAborted | ConnectionReset | UnexpectedEof)
}

/// A connection whose end is noted, once.
struct Noted {
    inner: ByteStream,
    log: Arc<ConnectionLog>,
    whose: Whose,
    has_ended: bool,
}

impl Noted {
    fn end(&mut self, how: Happened) {
        if !std::mem::replace(&mut self.has_ended, true) {
            self.log.note(self.whose, how);
        }
    }

    fn seen<T>(&mut self, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(why)) = &polled {
            if self.whose.is_own && !self.has_ended {
                self.log.failed(self.whose, why.to_string());
            }
            self.end(if is_closed(why) { Happened::Closed } else { Happened::Broken });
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
