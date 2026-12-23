//! A stream listener as an endpoint: messages in and out by address.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::Bytes;
use tokio::task::JoinHandle;

use super::bytes::{ByteListener, ByteStream, ByteStreams};
use super::connection::serve;
use super::counters::{bump, StreamCounters, Tally};
use super::inbound::Inbound;
use super::limits::{BindStreamOpts, StreamLimits};
use super::outbox::Refused;
use super::table::{Connection, Table};
use crate::net::{Counters, UdpEndpoint};
use crate::types::{
    BindError, BindErrorReason, ConnectionId, PreIngressHook, RecvTap, SendError, SendErrorKind,
    UdpEndpointCounters, UdpPacket, UnreachedTap,
};

/// The wait after a failed accept, so that a lasting failure (no descriptor
/// left) does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(10);

/// What the endpoint and its connections' tasks share.
pub(super) struct Shared {
    streams: Arc<dyn ByteStreams>,
    local: SocketAddr,
    pub limits: StreamLimits,
    pub table: Table,
    pub inbound: Inbound,
    pub counters: Counters,
    pub tally: Tally,
    pub pre_ingress: Option<PreIngressHook>,
    unreached: OnceLock<UnreachedTap>,
    pub clock: Clock,
}

impl Shared {
    async fn run(&self, connection: &Connection, stream: ByteStream) {
        let reason = serve(self, connection, stream).await;
        self.tally.closed(reason);
        self.forget(connection);
    }

    /// Nothing is left on `connection` from here on.
    fn forget(&self, connection: &Connection) {
        connection.outbox.finish();
        self.table.remove(connection);
        let unsent = u64::try_from(connection.outbox.unwritten()).unwrap_or(u64::MAX);
        self.tally.unsent.fetch_add(unsent, Ordering::Relaxed);
    }

    /// [`forget`](Self::forget) a connection that never opened, each message
    /// that waited on it told to the unreached tap.
    fn give_up(&self, connection: &Connection) {
        bump(&self.tally.dial_failures);
        connection.outbox.finish();
        if self.unreached.get().is_some() {
            for message in connection.outbox.take_waiting() {
                self.tell_unreached(message, connection.peer);
            }
        }
        self.forget(connection);
    }

    fn tell_unreached(&self, message: Bytes, peer: SocketAddr) {
        if let Some(tap) = self.unreached.get() {
            bump(&self.tally.unreached);
            tap(message, peer);
        }
    }

    async fn dial(&self, connection: &Connection) {
        let opening = self.streams.connect(self.local, connection.peer);
        match tokio::time::timeout(self.limits.connect_within, opening).await {
            Ok(Ok(stream)) => {
                bump(&self.tally.dialled);
                self.run(connection, stream).await;
            }
            Ok(Err(_)) | Err(_) => self.give_up(connection),
        }
    }
}

async fn accept(shared: Arc<Shared>, listener: Box<dyn ByteListener>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            bump(&shared.tally.accept_errors);
            tokio::time::sleep(ACCEPT_PAUSE).await;
            continue;
        };
        let Some(connection) = shared.table.add(peer) else { return };
        bump(&shared.tally.accepted);
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(&connection, stream).await });
    }
}

/// A bound stream listener. A message to an address goes on the most recent
/// connection to it, else on a new one opened there; a message received states
/// the connection it came in on ([`UdpPacket::connection`]).
///
/// Dropped, it accepts nothing more, and each connection ends once what waited
/// on it is written.
pub struct StreamEndpoint {
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
}

impl StreamEndpoint {
    /// Listens on `opts.bind.addr` over `streams`.
    pub async fn bind(
        streams: Arc<dyn ByteStreams>,
        opts: BindStreamOpts,
    ) -> Result<Self, BindError> {
        let BindStreamOpts { bind, limits } = opts;
        let listener = streams.listen(bind.addr).await.map_err(|e| BindError {
            reason: match e.kind() {
                std::io::ErrorKind::AddrInUse => BindErrorReason::AddrInUse,
                _ => BindErrorReason::OsError,
            },
            addr: bind.addr,
            message: e.to_string(),
        })?;
        let shared = Arc::new(Shared {
            streams,
            local: listener.local_addr(),
            limits,
            table: Table::new(limits.max_unwritten),
            inbound: Inbound::new(bind.queue_max),
            counters: Counters::default(),
            tally: Tally::default(),
            pre_ingress: bind.pre_ingress,
            unreached: OnceLock::new(),
            clock: bind.clock,
        });
        let accepting = tokio::spawn(accept(shared.clone(), listener));
        Ok(Self { shared, accepting })
    }

    /// Puts `message` on the most recent connection to `dst`, or on a new one.
    fn put(&self, message: &Bytes, dst: SocketAddr) -> Result<(), Refused> {
        let (connection, new) = self.shared.table.newest_or_new(dst);
        let put = connection.outbox.push(message.clone());
        if new {
            let shared = self.shared.clone();
            tokio::spawn(async move { shared.dial(&connection).await });
        }
        put
    }

    /// What tells of this endpoint once it is dropped.
    pub fn watch(&self) -> StreamWatch {
        StreamWatch(self.shared.clone())
    }
}

fn refusal(refused: Refused) -> SendError {
    SendError {
        message: match refused {
            Refused::Full => "the peer does not read".to_string(),
            Refused::Ending => "the connection is ending".to_string(),
        },
        kind: SendErrorKind::WouldBlock,
    }
}

/// A stream endpoint seen from outside, dropped or not.
#[derive(Clone)]
pub struct StreamWatch(Arc<Shared>);

impl StreamWatch {
    pub fn local_addr(&self) -> SocketAddr {
        self.0.local
    }

    /// The messages queued for its reader; 0 once it is dropped.
    pub fn queue_depth(&self) -> usize {
        self.0.inbound.load().depth
    }

    pub fn counters(&self) -> StreamCounters {
        self.0.tally.read()
    }
}

#[async_trait]
impl UdpEndpoint for StreamEndpoint {
    /// `Ok` says the message waits on a connection to `dst`, one being opened
    /// included.
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        let message = Bytes::copy_from_slice(buf);
        let put = match self.put(&message, dst) {
            Err(Refused::Ending) => self.put(&message, dst),
            put => put,
        };
        if put == Err(Refused::Full) {
            self.shared.tell_unreached(message, dst);
        }
        put.map_err(refusal)
    }

    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        connection: ConnectionId,
    ) -> Result<(), SendError> {
        let Some(connection) = self.shared.table.get(connection) else {
            return self.send_to(buf, dst).await;
        };
        match connection.outbox.push(Bytes::copy_from_slice(buf)) {
            Err(Refused::Ending) => self.send_to(buf, dst).await,
            put => put.map_err(refusal),
        }
    }

    async fn send_open(&self, buf: &[u8], peer: SocketAddr) -> Result<(), SendError> {
        let put = |c: Arc<Connection>| c.outbox.push(Bytes::copy_from_slice(buf));
        match self.shared.table.newest(peer).map_or(Err(Refused::Ending), put) {
            Err(Refused::Ending) => Err(SendError {
                message: "no connection is open with the peer".to_string(),
                kind: SendErrorKind::NotConnected,
            }),
            put => put.map_err(refusal),
        }
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.shared.inbound.take().await
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.shared.inbound.poll()
    }

    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.shared.inbound.peek_all()
    }

    fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    fn queue_depth(&self) -> usize {
        self.shared.inbound.load().depth
    }

    fn queue_wait(&self) -> Duration {
        self.shared.inbound.load().wait
    }

    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        crate::types::arrival_age(arrival_ms, &self.shared.clock)
    }

    fn queue_max(&self) -> usize {
        self.shared.inbound.capacity()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.shared.counters.snapshot()
    }

    fn stream_counters(&self) -> Option<StreamCounters> {
        Some(self.shared.tally.read())
    }

    fn install_recv_tap(&self, tap: RecvTap) -> bool {
        self.shared.inbound.install_tap(tap);
        true
    }

    fn install_unreached_tap(&self, tap: UnreachedTap) -> bool {
        self.shared.unreached.set(tap).is_ok()
    }
}

impl Drop for StreamEndpoint {
    fn drop(&mut self) {
        self.accepting.abort();
        self.shared.table.release();
        self.shared.inbound.close();
    }
}
