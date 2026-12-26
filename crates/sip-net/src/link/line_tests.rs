use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use sip_message::Transport;
use tokio::io::{DuplexStream, ReadBuf};

use super::*;
use crate::link::{CameOn, Outside, Welcome};

/// A stream whose far end reads nothing more, and whose last bytes are still to read.
struct Deaf(DuplexStream);

impl AsyncRead for Deaf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Deaf {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_write_that_fails_ends_no_read_before_its_last_message() {
    let (near, mut far) = tokio::io::duplex(64);
    let address = SocketAddr::from(([198, 51, 100, 1], 5060));
    let outside = Outside { transport: Transport::Tcp, address };
    let came = Facts::CameOn(CameOn { outside, peer: None });
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        for _ in 0..3 {
            let envelope = came.around(&[b'x'; 500]).expect("an envelope");
            far.write_all(&envelope).await.expect("is read");
        }
    });
    let line = Line::<Welcome>::new(1, address, &LinkLimits::DEFAULT);
    line.outbox.push(Bytes::from_static(b"lost")).expect("takes it");
    let mut taken = 0;
    let ended = line.carry(Box::new(Deaf(near)), &LinkLimits::DEFAULT, |_, _| {
        taken += 1;
        Ok(())
    });
    assert_eq!((ended.await, taken), (CloseReason::Broken, 3));
    assert!(line.outbox.is_ending(), "nothing more is put on it");
}
