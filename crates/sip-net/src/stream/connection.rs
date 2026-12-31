//! One connection's life: what arrives is split and queued, what waits is
//! written, until either side ends it.

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use sip_message::stream::{StreamItem, StreamSplitter};
use sip_message::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, Instant};

use super::bytes::ByteStream;
use super::counters::{bump, CloseReason};
use super::endpoint::Shared;
use super::idle::Carried;
use super::inbound::{Behind, Lane, Place};
use super::secure::{Insecure, PeerIdentity, Secured, Unfit};
use super::table::Connection;
use super::zone::TrustZone;
use crate::arrival::Arrival;
use crate::pre_ingress;
use crate::traffic::{Direction, MessageKind, OpenedBy, Row};
use crate::types::{PreIngressAction, Sign};

/// The bytes one read takes at most.
const READ_BYTES: usize = 8_192;

/// The items one connection hands up before the other tasks of its thread get
/// their turn.
const ITEMS_PER_TURN: usize = 32;

/// The bytes of a connection served, and whose they are.
pub(super) struct Held {
    stream: ByteStream,
    /// `None` where the listener authenticates nobody.
    pub peer: Option<Arc<PeerIdentity>>,
    /// Its trust zone where the listener secures nothing and tells them apart.
    zone: Option<TrustZone>,
    unfit: Unfit,
}

impl Held {
    pub fn plain(stream: ByteStream, zone: Option<TrustZone>) -> Self {
        Self { stream, peer: None, zone, unfit: Box::pin(std::future::pending()) }
    }

    pub fn secured(secured: Secured) -> Self {
        let Secured { stream, peer, unfit } = secured;
        Self { stream, peer: Some(Arc::new(peer)), zone: None, unfit }
    }
}

/// Serves `connection` over `held` until it ends, and says why. Asked to end,
/// it has [`write_within`](super::StreamLimits::write_within) for all that
/// waits, and as long again for its peer to close: what that one writes until it reads
/// the end is read and handed up.
pub(super) async fn serve(
    shared: &Shared,
    connection: &Connection,
    held: Held,
    opened_by: OpenedBy,
) -> CloseReason {
    let Held { stream, peer, zone, mut unfit } = held;
    let within = shared.limits.write_within;
    let (mut reader, writer) = tokio::io::split(stream);
    connection.outbox.open();
    shared.tell_sign(connection, Sign::Opened);
    let carried = Carried::new(matches!(opened_by, OpenedBy::ThisSide));
    let reason = {
        let whose = ((peer.clone(), zone), &carried);
        let mut read = std::pin::pin!(read(shared, connection, whose, &mut reader));
        let reason = tokio::select! {
            biased;
            () = &mut unfit => CloseReason::PeerUnfit,
            reason = connection.outbox.until_cut() => reason,
            reason = write(connection, within, (writer, &carried)) => reason,
            () = overdue(connection, within) => CloseReason::NotReading,
            () = carried.until_idle(&shared.limits), if peer.is_none() => CloseReason::Idle,
            reason = &mut read => reason,
        };
        if reason == CloseReason::Released {
            tokio::select! {
                biased;
                () = unfit => {}
                _ = timeout(within, read) => {}
            }
        }
        reason
    };
    told_by_peer(connection, reason, &mut reader).await
}

/// How long what a peer said last is read for, once a write to it fails.
const LAST_WORDS: Duration = Duration::from_millis(200);

/// `reason`, or that the peer refused this side: it closes behind its refusal,
/// so a write may fail before that is read. A peer that says anything else took
/// the connection.
async fn told_by_peer(
    connection: &Connection,
    reason: CloseReason,
    reader: &mut (impl AsyncRead + Unpin),
) -> CloseReason {
    if reason != CloseReason::Broken || !connection.outbox.is_unheard() {
        return reason;
    }
    connection.outbox.finish();
    let mut buf = vec![0_u8; READ_BYTES];
    match timeout(LAST_WORDS, reader.read(&mut buf)).await {
        Ok(Err(error)) => failed(&error, false),
        Ok(Ok(_)) | Err(_) => reason,
    }
}

/// Why a read failed with `error`, `mid_message` or not. A secured stream closed
/// with no word of it is an error to its reader, and usual.
fn failed(error: &std::io::Error, mid_message: bool) -> CloseReason {
    let refused = error.get_ref().and_then(|inner| inner.downcast_ref::<Insecure>());
    match refused {
        Some(Insecure::RefusedByPeer) => CloseReason::RefusedByPeer,
        _ if error.kind() == ErrorKind::UnexpectedEof && !mid_message => CloseReason::PeerClosed,
        _ => CloseReason::Broken,
    }
}

/// Ends `within` after the connection was asked to end.
async fn overdue(connection: &Connection, within: Duration) {
    connection.outbox.until_ending().await;
    tokio::time::sleep(within).await;
}

/// Writes `message` to its last byte: a secured stream keeps some until it is
/// flushed.
async fn write_out(writer: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> std::io::Result<()> {
    writer.write_all(message).await?;
    writer.flush().await
}

async fn write(
    connection: &Connection,
    within: Duration,
    (mut writer, carried): (impl AsyncWrite + Unpin, &Carried),
) -> CloseReason {
    while let Some(message) = connection.outbox.next().await {
        match timeout(within, write_out(&mut writer, &message)).await {
            Ok(Ok(())) => {
                carried.bytes();
                connection.outbox.written(message.len());
            }
            Ok(Err(_)) => return CloseReason::Broken,
            Err(_) => return CloseReason::NotReading,
        }
    }
    let _ = timeout(within, writer.shutdown()).await;
    CloseReason::Released
}

/// What one connection's reader keeps from one message to the next.
struct Reading<'a> {
    splitter: StreamSplitter,
    lane: Arc<Lane>,
    /// Items handed up since the last yield, whatever number of reads they took.
    turn: usize,
    behind: Option<Behind<'a>>,
    peer: Option<Arc<PeerIdentity>>,
    zone: Option<TrustZone>,
}

impl Reading<'_> {
    /// The counts of the peer read.
    fn row(&self, shared: &Shared) -> Arc<Row> {
        shared.traffic.of(self.peer.as_ref().map(|identity| &identity.name))
    }

    /// Reads what is there now, else waits for it, caught up.
    async fn next_bytes(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        let mut read = std::pin::pin!(reader.read(buf));
        if self.behind.is_some() {
            tokio::select! {
                biased;
                read = &mut read => return read,
                () = std::future::ready(()) => self.behind = None,
            }
        }
        read.await
    }
}

/// Reads messages to the end of the stream, on past the end of what this side writes: a
/// socket closed on bytes unread is reset, and its peer loses what it had not read yet. What
/// comes then tells nothing of where the network leads the address now.
async fn read(
    shared: &Shared,
    connection: &Connection,
    ((peer, zone), carried): ((Option<Arc<PeerIdentity>>, Option<TrustZone>), &Carried),
    reader: &mut (impl AsyncRead + Unpin),
) -> CloseReason {
    let mut reading = Reading {
        splitter: StreamSplitter::new(shared.limits.max_message),
        lane: shared.inbound.lane(&shared.limits, peer.as_ref().map(|peer| &peer.name)),
        turn: 0,
        behind: None,
        peer,
        zone,
    };
    let mut buf = vec![0_u8; READ_BYTES];
    let mut started: Option<Instant> = None;
    let mut heard = false;
    loop {
        let read = match started {
            None => reading.next_bytes(reader, &mut buf).await,
            Some(at) => {
                let left = shared.limits.message_within.saturating_sub(at.elapsed());
                match timeout(left, reading.next_bytes(reader, &mut buf)).await {
                    Ok(read) => read,
                    Err(_) => return CloseReason::SlowMessage,
                }
            }
        };
        let bytes = match read {
            Ok(0) => return CloseReason::PeerClosed,
            Ok(n) => buf.get(..n).unwrap_or(&buf),
            Err(error) => return failed(&error, reading.splitter.mid_message()),
        };
        if !std::mem::replace(&mut heard, true) {
            connection.outbox.heard();
        }
        if !connection.outbox.is_ending() {
            shared.tell_sign(connection, Sign::Heard);
        }
        carried.bytes();
        reading.splitter.push(bytes);
        let messages = match hand_up(shared, connection, &mut reading).await {
            Ok(messages) => messages,
            Err(reason) => return reason,
        };
        if messages > 0 {
            carried.message();
        }
        started = match (reading.splitter.mid_message(), started) {
            (false, _) => None,
            (true, Some(at)) if messages == 0 => Some(at),
            (true, _) => {
                carried.begun();
                Some(Instant::now())
            }
        };
    }
}

/// Takes every item read, and says how many were messages.
async fn hand_up<'a>(
    shared: &'a Shared,
    connection: &Connection,
    reading: &mut Reading<'a>,
) -> Result<usize, CloseReason> {
    let mut messages: usize = 0;
    while let Some(item) = reading.splitter.next_item().map_err(|_| CloseReason::Framing)? {
        match item {
            StreamItem::Ping => {
                bump(&shared.tally.pings);
                connection.outbox.answer_ping();
            }
            StreamItem::Message(message) => {
                messages = messages.saturating_add(1);
                deliver(shared, connection, reading, message).await?;
            }
        }
        reading.turn = reading.turn.saturating_add(1);
        if reading.turn == ITEMS_PER_TURN {
            reading.turn = 0;
            shared_loop::yield_now().await;
        }
    }
    Ok(messages)
}

/// The place of a message of `len` bytes, waited for as long as its connection
/// may go unread; `None` past it.
async fn place<'a>(
    shared: &'a Shared,
    connection: &Connection,
    reading: &mut Reading<'a>,
    len: usize,
) -> Option<Place> {
    let Reading { lane, behind, .. } = reading;
    if let Some(place) = shared.inbound.free_place(lane, len) {
        return Some(place);
    }
    behind.get_or_insert_with(|| shared.inbound.behind(connection.id));
    let _unread = shared.tally.unread();
    timeout(shared.limits.unread_within, shared.inbound.place(lane, len)).await.ok().flatten()
}

/// Leaves the connection unread for as long as the rate of what is refused of its peer
/// asks.
async fn after_a_refusal<'a>(
    shared: &'a Shared,
    connection: &Connection,
    Reading { lane, behind, .. }: &mut Reading<'a>,
) {
    let wait = lane.wait_of_one_refused(shared.limits.refused);
    if wait.is_zero() {
        return;
    }
    behind.get_or_insert_with(|| shared.inbound.behind(connection.id));
    let _unread = shared.tally.unread();
    tokio::time::sleep(wait).await;
}

/// Queues one message as the pre-ingress hook decides, once it has a place. A
/// message that gets none ends its connection; one that arrives after the
/// endpoint is dropped is ignored.
async fn deliver<'a>(
    shared: &'a Shared,
    connection: &Connection,
    reading: &mut Reading<'a>,
    message: Bytes,
) -> Result<(), CloseReason> {
    if shared.inbound.is_closed() {
        return Ok(());
    }
    let counters = &shared.datagrams;
    let mut arrival = Arrival::on_connection(message, shared.transport(), reading.peer.clone());
    let load = shared.inbound.load();
    let hook = shared.pre_ingress.as_ref();
    let verdict = pre_ingress::judge(hook, &mut arrival, connection.peer, load, counters);
    if !matches!(verdict, PreIngressAction::Accept | PreIngressAction::AcceptAhead) {
        let kind = MessageKind::of_written(arrival.raw());
        reading.row(shared).message(shared.transport(), Direction::In, kind);
    }
    match verdict {
        PreIngressAction::Drop => {
            bump(&counters.pre_ingress_dropped);
            after_a_refusal(shared, connection, reading).await;
        }
        PreIngressAction::Close => {
            bump(&counters.pre_ingress_dropped);
            return Err(CloseReason::OverLimit);
        }
        PreIngressAction::Reply { datagram, .. } => {
            bump(&counters.pre_ingress_replies);
            let kind = MessageKind::of_written(&datagram);
            if connection.outbox.push(Bytes::from(datagram).into()).is_err() {
                bump(&counters.pre_ingress_reply_failures);
            } else {
                reading.row(shared).message(shared.transport(), Direction::Out, kind);
            }
            after_a_refusal(shared, connection, reading).await;
        }
        PreIngressAction::Accept | PreIngressAction::AcceptAhead => {
            let arrival_ms = u64::try_from(shared.clock.now_ms()).unwrap_or(0);
            let mut packet = arrival.into_packet(connection.peer, arrival_ms);
            packet.connection = Some(connection.id);
            packet.zone.clone_from(&reading.zone);
            let Some(place) = place(shared, connection, reading, packet.raw.len()).await else {
                shared.inbound.refused(&packet);
                bump(&counters.tail_dropped);
                return Err(CloseReason::InboundFull);
            };
            if shared.inbound.put(connection.id, packet, place) {
                bump(&counters.enqueued);
            }
        }
    }
    Ok(())
}
