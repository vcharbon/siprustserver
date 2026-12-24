//! The stream of a secured connection: its errors say what the peer said.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use sip_net::stream::{ByteStream, Insecure};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsStream;

use crate::reason;

/// A TLS stream that reads an alert on this side's certificate as the peer's
/// refusal. In TLS 1.3 a server
/// judges this side's certificate once this side took the handshake for over.
pub(crate) struct Telling(pub TlsStream<ByteStream>);

fn told(error: io::Error) -> io::Error {
    if reason::is_refusal(&error) {
        io::Error::other(Insecure::RefusedByPeer)
    } else {
        error
    }
}

impl AsyncRead for Telling {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf).map_err(told)
    }
}

impl AsyncWrite for Telling {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
