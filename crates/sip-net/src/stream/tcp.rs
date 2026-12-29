//! Byte streams over TCP sockets.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use super::bytes::{ByteListener, ByteStream, ByteStreams, CountedStream};
use super::secure::Ends;
use crate::socket_stats::unacknowledged;

/// The connections the kernel holds complete before they are accepted, capped
/// by `net.core.somaxconn`.
const BACKLOG: i32 = 1_024;

/// TCP sockets, and how the kernel finds a dead one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpStreams {
    /// The silence after which the kernel probes the peer, and between two
    /// probes: what keeps a NAT's binding open, and finds an idle connection dead.
    pub keepalive: Duration,
    /// The longest time sent data or a probe stays unacknowledged before the
    /// connection is dead (`TCP_USER_TIMEOUT`). Under Timer F, so a request
    /// soon finds a peer's newer connection.
    pub unacknowledged: Duration,
}

impl Default for TcpStreams {
    fn default() -> Self {
        Self { keepalive: Duration::from_secs(5), unacknowledged: Duration::from_secs(10) }
    }
}

impl TcpStreams {
    /// The longest an idle connection whose peer is gone passes for open: until the first
    /// probe past [`unacknowledged`](Self::unacknowledged), the second one at the earliest.
    pub fn idle_dead_within(&self) -> Duration {
        let mut dead = self.keepalive.saturating_mul(2);
        while !self.keepalive.is_zero() && dead <= self.unacknowledged {
            dead = dead.saturating_add(self.keepalive);
        }
        dead
    }

    /// The longest any connection whose peer is gone passes for open: written to just before
    /// it was found dead, it waits for that one's acknowledgement.
    pub fn dead_within(&self) -> Duration {
        self.idle_dead_within().saturating_add(self.unacknowledged)
    }
}

impl CountedStream for TcpStream {
    fn unacknowledged(&self) -> Option<usize> {
        unacknowledged(self).ok().flatten()
    }
}

impl TcpStreams {
    /// From the IP address `from` and a port of the kernel's choice.
    async fn open(&self, from: SocketAddr, to: SocketAddr) -> io::Result<TcpStream> {
        let socket = if to.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if !from.ip().is_unspecified() {
            socket.bind(SocketAddr::new(from.ip(), 0))?;
        }
        let stream = socket.connect(to).await?;
        self.settle(&stream)?;
        Ok(stream)
    }

    fn settle(&self, stream: &TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let socket = SockRef::from(stream);
        let probes = TcpKeepalive::new().with_time(self.keepalive).with_interval(self.keepalive);
        socket.set_tcp_keepalive(&probes)?;
        socket.set_tcp_user_timeout(Some(self.unacknowledged))
    }
}

/// A listening socket. An IPv6 one serves IPv6 alone, as a UDP bind does.
fn listening(addr: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket)
}

#[async_trait]
impl ByteStreams for TcpStreams {
    async fn listen(&self, addr: SocketAddr) -> io::Result<Box<dyn ByteListener>> {
        let listener = TcpListener::from_std(listening(addr)?.into())?;
        let local = listener.local_addr()?;
        Ok(Box::new(Listening { listener, local, streams: *self }))
    }

    /// From the listener's IP address and a port of the kernel's choice.
    async fn connect(&self, from: SocketAddr, to: SocketAddr) -> io::Result<ByteStream> {
        Ok(Box::new(self.open(from, to).await?))
    }

    async fn connect_counted(
        &self,
        from: SocketAddr,
        to: SocketAddr,
    ) -> io::Result<Box<dyn CountedStream>> {
        Ok(Box::new(self.open(from, to).await?))
    }
}

struct Listening {
    listener: TcpListener,
    local: SocketAddr,
    streams: TcpStreams,
}

#[async_trait]
impl ByteListener for Listening {
    /// A connection its peer left already is passed over: the fault is its own.
    async fn accept(&self) -> io::Result<(Box<dyn CountedStream>, Ends)> {
        loop {
            let (stream, peer) = self.listener.accept().await?;
            let local = self.streams.settle(&stream).and_then(|()| stream.local_addr());
            if let Ok(local) = local {
                return Ok((Box::new(stream), Ends { local, peer }));
            }
        }
    }

    fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dead_connection_is_found_by_the_first_probe_past_the_limit() {
        let dead = |keepalive, unacknowledged| {
            let [keepalive, unacknowledged] = [keepalive, unacknowledged].map(Duration::from_secs);
            let sockets = TcpStreams { keepalive, unacknowledged };
            (sockets.idle_dead_within().as_secs(), sockets.dead_within().as_secs())
        };
        assert_eq!([dead(5, 10), dead(30, 10), dead(1, 1)], [(15, 25), (60, 70), (2, 3)]);
    }
}
