//! One open connection of a link: messages read off it and written on it until either
//! side ends it.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use sip_message::stream::{StreamItem, StreamSplitter};
use sip_message::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use super::limits::LinkLimits;
use crate::stream::{ByteStream, CloseReason, Outbox};

/// The bytes one read takes at most.
const READ_BYTES: usize = 65_536;

/// The messages taken before the other tasks of the thread get their turn.
const PER_TURN: usize = 32;

/// One connection of a link.
#[derive(Debug)]
pub(super) struct Line {
    /// Never used twice by one end, and never 0.
    pub serial: u32,
    pub far: SocketAddr,
    pub outbox: Outbox,
}

impl Line {
    pub fn new(serial: u32, far: SocketAddr, limits: &LinkLimits) -> Self {
        let outbox = Outbox::new(limits.max_unwritten);
        outbox.open();
        Self { serial, far, outbox }
    }

    /// Carries what `outbox` holds to the other end and hands `take` each message of
    /// it, the next being read once it is taken, until either ends. A write that fails ends
    /// no read: `write_failed` is told, and what the other end sent before is taken first,
    /// for as long as a write may take. An end that did not read is told that no more comes,
    /// so it ends the connection as soon as it reads on.
    pub async fn carry<T: Future<Output = ()>>(
        &self,
        stream: ByteStream,
        limits: &LinkLimits,
        take: impl FnMut(Bytes) -> T,
        write_failed: impl FnOnce(),
    ) -> CloseReason {
        let (reader, writer) = tokio::io::split(stream);
        let mut reading = std::pin::pin!(read(&self.outbox, reader, limits.max_message, take));
        let written = tokio::select! {
            biased;
            reason = &mut reading => return reason,
            reason = write(&self.outbox, limits.write_within, writer) => reason,
        };
        write_failed();
        match timeout(limits.write_within, reading).await {
            Ok(_) | Err(_) => written,
        }
    }
}

async fn write(
    outbox: &Outbox,
    within: Duration,
    mut writer: impl AsyncWrite + Unpin,
) -> CloseReason {
    while let Some(message) = outbox.next().await {
        match timeout(within, writer.write_all(&message)).await {
            Ok(Ok(())) => outbox.written(message.len()),
            Ok(Err(_)) => return CloseReason::Broken,
            Err(_) => {
                let _ = timeout(within, writer.shutdown()).await;
                return CloseReason::NotReading;
            }
        }
    }
    let _ = timeout(within, writer.shutdown()).await;
    CloseReason::Released
}

async fn read<T: Future<Output = ()>>(
    outbox: &Outbox,
    mut reader: impl AsyncRead + Unpin,
    max_message: usize,
    mut take: impl FnMut(Bytes) -> T,
) -> CloseReason {
    let mut splitter = StreamSplitter::new(max_message);
    let mut buf = vec![0_u8; READ_BYTES];
    let mut taken: usize = 0;
    loop {
        let read = match reader.read(&mut buf).await {
            Ok(0) if !splitter.mid_message() => return CloseReason::PeerClosed,
            Ok(0) | Err(_) => return CloseReason::Broken,
            Ok(read) => read,
        };
        splitter.push(buf.get(..read).unwrap_or_default());
        loop {
            match splitter.next_item() {
                Ok(Some(StreamItem::Message(message))) => take(message).await,
                Ok(Some(StreamItem::Ping)) => outbox.answer_ping(),
                Ok(None) => break,
                Err(_) => return CloseReason::Framing,
            }
            taken = taken.saturating_add(1);
            if taken >= PER_TURN {
                taken = 0;
                tokio::task::yield_now().await;
            }
        }
    }
}

#[cfg(test)]
#[path = "line_tests.rs"]
mod tests;
