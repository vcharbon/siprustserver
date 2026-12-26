//! One open connection of a link: envelopes read off it and written on it until
//! either side ends it.

use std::net::SocketAddr;
use std::time::Duration;

use sip_message::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use super::end::LinkLimits;
use super::envelope::{Facts, Head, HEAD_BYTES};
use crate::stream::{ByteStream, CloseReason, Outbox};

/// The bytes one read takes at most.
const READ_BYTES: usize = 65_536;

/// The envelopes taken before the other tasks of the thread get their turn.
const PER_TURN: usize = 32;

/// One connection of a link and what its other end said of itself.
#[derive(Debug)]
pub(super) struct Line<Said> {
    /// Never used twice by one end.
    pub serial: u32,
    pub far: SocketAddr,
    pub outbox: Outbox,
    pub said: std::sync::Mutex<Option<Said>>,
}

impl<Said> Line<Said> {
    pub fn new(serial: u32, far: SocketAddr, limits: &LinkLimits) -> Self {
        let outbox = Outbox::new(limits.max_unwritten);
        outbox.open();
        Self { serial, far, outbox, said: std::sync::Mutex::new(None) }
    }

    pub fn has_said(&self, sound: impl FnOnce(&Said) -> bool) -> bool {
        crate::poison::link(&self.said).as_ref().is_some_and(sound)
    }

    /// Carries what `outbox` holds to the other end and hands `take` each envelope of
    /// it, until either ends. A write that fails ends no read: what the other end sent
    /// before is taken first, for as long as a write may take.
    pub async fn carry(
        &self,
        stream: ByteStream,
        limits: &LinkLimits,
        take: impl FnMut(Facts, Bytes) -> Result<(), CloseReason>,
    ) -> CloseReason {
        let (reader, writer) = tokio::io::split(stream);
        let mut reading =
            std::pin::pin!(read(BufReader::with_capacity(READ_BYTES, reader), limits, take));
        let written = tokio::select! {
            biased;
            reason = &mut reading => return reason,
            reason = write(&self.outbox, limits.write_within, writer) => reason,
            () = self.unsaid(limits.greeted_within) => return CloseReason::Idle,
        };
        self.outbox.finish();
        match timeout(limits.write_within, reading).await {
            Ok(_) | Err(_) => written,
        }
    }

    /// Resolves where the other end says nothing of itself `within`.
    async fn unsaid(&self, within: Duration) {
        tokio::time::sleep(within).await;
        if self.has_said(|_| true) {
            std::future::pending::<()>().await;
        }
    }
}

async fn write(
    outbox: &Outbox,
    within: Duration,
    mut writer: impl AsyncWrite + Unpin,
) -> CloseReason {
    while let Some(envelope) = outbox.next().await {
        match timeout(within, writer.write_all(&envelope)).await {
            Ok(Ok(())) => outbox.written(envelope.len()),
            Ok(Err(_)) => return CloseReason::Broken,
            Err(_) => return CloseReason::NotReading,
        }
    }
    let _ = timeout(within, writer.shutdown()).await;
    CloseReason::Released
}

async fn read(
    mut reader: impl AsyncRead + Unpin,
    limits: &LinkLimits,
    mut take: impl FnMut(Facts, Bytes) -> Result<(), CloseReason>,
) -> CloseReason {
    let mut taken: usize = 0;
    loop {
        match next_envelope(&mut reader, limits.max_message).await {
            Ok((facts, message)) => {
                if let Err(reason) = take(facts, message) {
                    return reason;
                }
            }
            Err(reason) => return reason,
        }
        taken = taken.saturating_add(1);
        if taken >= PER_TURN {
            taken = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// The next envelope whole. Nothing is kept for one before its lengths are known to be
/// within bounds.
async fn next_envelope(
    reader: &mut (impl AsyncRead + Unpin),
    max_message: usize,
) -> Result<(Facts, Bytes), CloseReason> {
    let mut head = [0_u8; HEAD_BYTES];
    match reader.read(&mut head).await {
        Ok(0) => return Err(CloseReason::PeerClosed),
        Ok(n) => {
            let rest = head.get_mut(n..).unwrap_or_default();
            reader.read_exact(rest).await.map_err(|_| CloseReason::Broken)?;
        }
        Err(_) => return Err(CloseReason::Broken),
    }
    let head = Head::read(&head, max_message).map_err(|_| CloseReason::Framing)?;
    let facts = exactly(reader, head.facts).await?;
    let facts = head.facts_in(&facts).map_err(|_| CloseReason::Framing)?;
    Ok((facts, exactly(reader, head.message).await?.into()))
}

async fn exactly(
    reader: &mut (impl AsyncRead + Unpin),
    len: usize,
) -> Result<Vec<u8>, CloseReason> {
    let mut bytes = vec![0_u8; len];
    reader.read_exact(&mut bytes).await.map_err(|_| CloseReason::Broken)?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "line_tests.rs"]
mod tests;
