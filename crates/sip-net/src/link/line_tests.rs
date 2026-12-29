use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{DuplexStream, ReadBuf};

use super::super::outbox::Given;
use super::*;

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
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        for _ in 0..3 {
            let head = "INFO sip:a@192.0.2.1 SIP/2.0\r\nContent-Length: 500\r\n\r\n";
            let message = [head.as_bytes(), &[b'x'; 500]].concat();
            far.write_all(&message).await.expect("is read");
        }
    });
    let line = Line::new(1, address, &LinkLimits::DEFAULT);
    let lost = Given { message: Bytes::from_static(b"lost"), other: None };
    line.outbox.push(lost).expect("takes it");
    let mut taken = 0;
    let ended = line.carry(
        (Deaf(near), |_| None),
        &LinkLimits::DEFAULT,
        |_| {
            taken += 1;
            std::future::ready(())
        },
        (|| line.outbox.finish(), || ()),
    );
    assert_eq!((ended.await.reason, taken), (CloseReason::Broken, 3));
    assert!(!line.outbox.is_ending(), "the far machine answers: the line may be resumed");
}

/// A far machine that acknowledges slowly outlives the time a write may take: what is
/// written reaches it, and only what is not goes elsewhere.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_still_gets_what_was_written() {
    let limits = LinkLimits::DEFAULT;
    let (near, _far) = tokio::io::duplex(8);
    let line = Line::new(1, SocketAddr::from(([198, 51, 100, 1], 5060)), &limits);
    for message in ["written", "not written"] {
        let message = Bytes::from_static(message.as_bytes());
        line.outbox.push(Given { message, other: None }).expect("takes it");
    }
    let elsewhere = Mutex::new(Vec::new());
    let ended = line.carry(
        (near, |_| Some(7)),
        &limits,
        |_| std::future::ready(()),
        (|| elsewhere.lock().unwrap().extend(line.outbox.take_all()), || ()),
    );
    assert_eq!(ended.await.reason, CloseReason::NotReading);
    let elsewhere: Vec<_> =
        elsewhere.into_inner().unwrap().into_iter().map(|given| given.message).collect();
    assert_eq!(elsewhere, [Bytes::from_static(b"not written")]);
}
