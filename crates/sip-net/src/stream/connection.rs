//! One connection's life: what arrives is split and queued, what waits is
//! written, until either side ends it.

use std::sync::atomic::Ordering;
use std::time::Duration;

use sip_message::stream::{StreamItem, StreamSplitter};
use sip_message::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, Instant};

use super::bytes::ByteStream;
use super::counters::{bump, CloseReason};
use super::endpoint::Shared;
use super::table::Connection;
use crate::arrival::Arrival;
use crate::pre_ingress;
use crate::types::PreIngressAction;

/// The bytes one read takes at most.
const READ_BYTES: usize = 8_192;

/// The items one connection hands up before the other tasks of its thread get
/// their turn.
const ITEMS_PER_TURN: usize = 32;

/// Serves `connection` over `stream` until it ends, and says why. Asked to end,
/// it has [`write_within`](super::StreamLimits::write_within) for all that
/// waits, and as long again for its peer to close.
pub(super) async fn serve(
    shared: &Shared,
    connection: &Connection,
    stream: ByteStream,
) -> CloseReason {
    let within = shared.limits.write_within;
    let (mut reader, writer) = tokio::io::split(stream);
    connection.outbox.open();
    let reason = tokio::select! {
        biased;
        reason = connection.outbox.until_cut() => reason,
        reason = write(connection, within, writer) => reason,
        () = overdue(connection, within) => CloseReason::NotReading,
        reason = read(shared, connection, &mut reader) => reason,
    };
    if reason == CloseReason::Released {
        let _ = timeout(within, discard(&mut reader)).await;
    }
    reason
}

/// Ends `within` after the connection was asked to end.
async fn overdue(connection: &Connection, within: Duration) {
    connection.outbox.until_ending().await;
    tokio::time::sleep(within).await;
}

/// Reads to the end of the stream: a socket closed on bytes unread is reset,
/// and its peer loses what it had not read yet.
async fn discard(reader: &mut (impl AsyncRead + Unpin)) {
    let mut buf = vec![0_u8; READ_BYTES];
    while reader.read(&mut buf).await.is_ok_and(|n| n > 0) {}
}

async fn write(
    connection: &Connection,
    within: Duration,
    mut writer: impl AsyncWrite + Unpin,
) -> CloseReason {
    while let Some(message) = connection.outbox.next().await {
        match timeout(within, writer.write_all(&message)).await {
            Ok(Ok(())) => connection.outbox.written(message.len()),
            Ok(Err(_)) => return CloseReason::Broken,
            Err(_) => return CloseReason::NotReading,
        }
    }
    let _ = timeout(within, writer.shutdown()).await;
    CloseReason::Released
}

async fn read(
    shared: &Shared,
    connection: &Connection,
    reader: &mut (impl AsyncRead + Unpin),
) -> CloseReason {
    let mut splitter = StreamSplitter::new(shared.limits.max_message);
    let mut buf = vec![0_u8; READ_BYTES];
    let mut started: Option<Instant> = None;
    let mut turn: usize = 0;
    loop {
        let read = match started {
            None => reader.read(&mut buf).await,
            Some(at) => {
                let left = shared.limits.message_within.saturating_sub(at.elapsed());
                match timeout(left, reader.read(&mut buf)).await {
                    Ok(read) => read,
                    Err(_) => return CloseReason::SlowMessage,
                }
            }
        };
        let bytes = match read {
            Ok(0) => return CloseReason::PeerClosed,
            Ok(n) => buf.get(..n).unwrap_or(&buf),
            Err(_) => return CloseReason::Broken,
        };
        splitter.push(bytes);
        let messages = match hand_up(shared, connection, &mut splitter, &mut turn).await {
            Ok(messages) => messages,
            Err(reason) => return reason,
        };
        started = match (splitter.mid_message(), started) {
            (false, _) => None,
            (true, Some(at)) if messages == 0 => Some(at),
            (true, _) => Some(Instant::now()),
        };
    }
}

/// Takes every item `splitter` holds, and says how many were messages. `turn`
/// counts the items since the last yield, whatever number of reads they took.
async fn hand_up(
    shared: &Shared,
    connection: &Connection,
    splitter: &mut StreamSplitter,
    turn: &mut usize,
) -> Result<usize, CloseReason> {
    let mut messages: usize = 0;
    while let Some(item) = splitter.next_item().map_err(|_| CloseReason::Framing)? {
        match item {
            StreamItem::Ping => {
                bump(&shared.tally.pings);
                connection.outbox.answer_ping();
            }
            StreamItem::Message(message) => {
                messages = messages.saturating_add(1);
                deliver(shared, connection, message)?;
            }
        }
        *turn = turn.saturating_add(1);
        if *turn == ITEMS_PER_TURN {
            *turn = 0;
            tokio::task::yield_now().await;
        }
    }
    Ok(messages)
}

/// Queues one message as the pre-ingress hook decides. A message that finds the
/// queue full ends its connection; one that arrives after the endpoint is
/// dropped is ignored.
fn deliver(shared: &Shared, connection: &Connection, message: Bytes) -> Result<(), CloseReason> {
    if shared.table.is_released() {
        return Ok(());
    }
    let counters = &shared.counters;
    let mut arrival = Arrival::new(message);
    let load = shared.queue.load();
    let hook = shared.pre_ingress.as_ref();
    match pre_ingress::judge(hook, &mut arrival, connection.peer, load, counters) {
        PreIngressAction::Drop => bump(&counters.pre_ingress_dropped),
        PreIngressAction::Reply { datagram, .. } => {
            bump(&counters.pre_ingress_replies);
            if connection.outbox.push(Bytes::from(datagram)).is_err() {
                bump(&counters.pre_ingress_reply_failures);
            }
        }
        action @ (PreIngressAction::Accept | PreIngressAction::AcceptAhead) => {
            let arrival_ms = u64::try_from(shared.clock.now_ms()).unwrap_or(0);
            let mut packet = arrival.into_packet(connection.peer, arrival_ms);
            packet.connection = Some(connection.id);
            if !shared.queue.offer_as(&action, packet) {
                if shared.table.is_released() {
                    return Ok(());
                }
                counters.tail_dropped.fetch_add(1, Ordering::Relaxed);
                return Err(CloseReason::InboundFull);
            }
            bump(&counters.enqueued);
        }
    }
    Ok(())
}
