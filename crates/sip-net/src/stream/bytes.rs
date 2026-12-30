//! Where a stream endpoint's bytes come from.

use std::io;
use std::net::SocketAddr;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use super::secure::Ends;

/// The bytes of one connection, both ways.
pub trait ByteDuplex: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteDuplex for T {}

/// One open connection. Dropping it closes it.
pub type ByteStream = Box<dyn ByteDuplex>;

/// A connection that tells how much of what was written on it the other machine has.
pub trait CountedStream: ByteDuplex {
    /// The bytes written that the other machine did not acknowledge, once the connection is
    /// lost too; `None` where the kernel does not tell.
    fn unacknowledged(&self) -> Option<usize>;
}

/// A network of byte streams.
#[async_trait]
pub trait ByteStreams: Send + Sync {
    /// Accept connections at `addr`, until the listener is dropped.
    async fn listen(&self, addr: SocketAddr) -> io::Result<Box<dyn ByteListener>>;

    /// Open a connection from the listener at `from` to `to`. It may never
    /// answer: the caller bounds it.
    async fn connect(&self, from: SocketAddr, to: SocketAddr) -> io::Result<ByteStream>;

    /// [`connect`](Self::connect), for who answers for what the other end did not get.
    async fn connect_counted(
        &self,
        from: SocketAddr,
        to: SocketAddr,
    ) -> io::Result<Box<dyn CountedStream>>;
}

/// An address that accepts connections.
#[async_trait]
pub trait ByteListener: Send + Sync {
    /// The next connection and its two addresses: the local one is the one its peer
    /// reached, whatever is listened on.
    async fn accept(&self) -> io::Result<(Box<dyn CountedStream>, Ends)>;

    /// The address listened on.
    fn local_addr(&self) -> SocketAddr;
}
