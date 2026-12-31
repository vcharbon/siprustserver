//! The `SignalingNetwork` + `UdpEndpoint` trait pair — the DI seam for the
//! network layer.
//!
//! The trait is the seam consumers depend on; implementations (real,
//! simulated) and decorators (recording, paranoid) all satisfy it. Methods
//! follow tokio idioms: `bind_udp` returns a boxed `UdpEndpoint`
//! trait object (so decorators can wrap it), `send_to` mirrors
//! `UdpSocket::send_to`, and inbound packets are read receiver-style with
//! `recv` / `try_recv`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_message::Transport;

use crate::stream::{BindStreamOpts, ByteStreams, PeerName, StreamCounters};
use crate::traffic::Traffic;
use crate::types::{
    BindError, BindErrorReason, BindUdpOpts, ConnectionId, Origin, Recipient, SendError,
    SendErrorKind, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};

/// A bound UDP endpoint. Owns its inbound queue (the `recv` side) and the
/// means to send (`send_to`). Dropping it releases the underlying socket /
/// routing-table slot.
#[async_trait]
pub trait UdpEndpoint: Send + Sync {
    /// Fire-and-forget send. Never suspends on the transport's readiness: a
    /// datagram the transport cannot take now fails with
    /// [`SendErrorKind::WouldBlock`]
    /// and is counted, so an ingress loop that sends inline is never parked by
    /// a peer it cannot reach (`docs/adr/0031`). The `async` is for the
    /// simulated fabric's own bookkeeping, not for waiting on a socket.
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError>;

    /// Sends to `recipient`. A connection is taken while it is open, wherever
    /// `dst` points (RFC 3261 §18.2.2). Once it is gone, and for a peer, the
    /// message goes on one of the same authenticated peer at `dst` or at its IP
    /// address, else on one opened to `dst` where that peer is expected there,
    /// else on any other of that peer, else on one opened where this side connects
    /// to it: a message meant for one peer reaches no other. Where nobody is
    /// authenticated, a connection that is gone, and any over UDP, is as
    /// [`send_to`](Self::send_to), and a peer is refused
    /// ([`NotConnected`](crate::types::SendErrorKind::NotConnected)). So is what another
    /// proxy could not send, by an endpoint that would not know to ask nobody else. An
    /// endpoint that wraps another forwards it.
    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        let message = match recipient {
            Recipient::Connection(_) => return self.send_to(buf, dst).await,
            Recipient::Peer(peer) => {
                format!("no peer is authenticated here, {} neither", peer.name)
            }
            Recipient::Handed(_) => "nothing another could not send leaves from here".to_string(),
        };
        Err(SendError { message, kind: SendErrorKind::NotConnected })
    }

    /// Sends to `dst`, a worker, what `origin` sent this side or this side answers in
    /// its place: on a link it says whose it is ([`crate::link`]), and goes to `other`,
    /// the worker that holds the call too, where `dst` is lost before it has the message.
    /// Elsewhere it is as [`send_to`](Self::send_to), but a message for another proxy is
    /// refused ([`NotConnected`](crate::types::SendErrorKind::NotConnected)): no link takes
    /// it there. An endpoint that wraps another forwards it.
    async fn pass_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        origin: Origin<'_>,
        other: Option<SocketAddr>,
    ) -> Result<(), SendError> {
        let _ = other;
        if matches!(origin, Origin::Elsewhere(_)) {
            let message = "no link leads to another proxy".to_string();
            return Err(SendError { message, kind: SendErrorKind::NotConnected });
        }
        self.send_to(buf, dst).await
    }

    /// The address [`send_on`](Self::send_on) sends to now, what a record of the
    /// send names: that of the open connection it takes, else `dst`. An endpoint
    /// that wraps another forwards it.
    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        let _ = recipient;
        dst
    }

    /// The authenticated peer a message sent to `dst` alone goes to: the only one
    /// expected there. `None` where there is none, or several, or nobody is
    /// authenticated. An endpoint that wraps another forwards it.
    fn peer_at(&self, dst: SocketAddr) -> Option<PeerName> {
        let _ = dst;
        None
    }

    /// The connection numbered `number` here, of the authenticated peer `peer` or of
    /// nobody known, open or not: what [`send_on`](Self::send_on) takes to answer on
    /// it, and that peer once it is gone. `None` where nothing is numbered. An endpoint
    /// that wraps another forwards it.
    fn connection_of(&self, number: u64, peer: Option<&PeerName>) -> Option<ConnectionId> {
        let _ = (number, peer);
        None
    }

    /// Where a message for the authenticated peer `name` goes: the address of its open
    /// connection at the first of the places this side connects to it at, else of its most
    /// recent open one, else the first of those places.
    /// `None` where there is neither, or nobody is authenticated. An endpoint that
    /// wraps another forwards it.
    fn address_of(&self, name: &PeerName) -> Option<SocketAddr> {
        let _ = name;
        None
    }

    /// Whether a connection of the authenticated peer `name` is open here, as `at` says. An
    /// endpoint that wraps another forwards it.
    fn is_open_to(&self, name: &PeerName, at: crate::types::OpenAt) -> bool {
        let _ = (name, at);
        false
    }

    /// Asks whoever sends here on a link ([`crate::link`]) to send no more, and resolves
    /// once all they sent is queued and all this side sent is written. It goes on sending.
    /// Every endpoint of the link does it for all of them, and a second call asks nothing
    /// again. `false` at once where nobody sends on a link. An endpoint that wraps another
    /// forwards it.
    async fn leave(&self) -> bool {
        false
    }

    /// Ends the receiving: once it resolves no task of the endpoint's own holds its
    /// socket, and its address is free as soon as it is dropped. What is queued stays to
    /// be read, and its counters stand. Nothing where the drop alone frees the address
    /// (the simulated fabric), nor over connections. An endpoint that wraps another
    /// forwards it.
    async fn close(&self) {}

    /// Await the next inbound packet. `None` once the
    /// endpoint's queue is closed and drained.
    async fn recv(&self) -> Option<UdpPacket>;

    /// The packets queued and not yet read, oldest first, left queued: what a
    /// test fabric inspects at the end of a run without reading it. Empty
    /// where the transport cannot tell (a kernel socket).
    fn peek_queued(&self) -> Vec<UdpPacket> {
        Vec::new()
    }

    /// Non-blocking inbound poll.
    fn try_recv(&self) -> Option<UdpPacket>;

    /// The bound local address.
    fn local_addr(&self) -> SocketAddr;

    /// The local address a datagram to `dst` leaves from: the bound address
    /// for an endpoint over one socket; an endpoint that picks a socket per
    /// destination answers per `dst`.
    fn egress_local_addr(&self, dst: SocketAddr) -> SocketAddr {
        let _ = dst;
        self.local_addr()
    }

    /// Current inbound-queue depth.
    fn queue_depth(&self) -> usize;

    /// How long the oldest datagram of the inbound queue has waited, read
    /// now; zero when none waits, and for an endpoint that stamps no arrival
    /// (a test double). Over connections the messages of one that is behind are
    /// left out: they tell it themselves ([`UdpPacket::behind_ms`]).
    fn queue_wait(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }

    /// How long ago a datagram of this endpoint stamped `arrival_ms`
    /// ([`UdpPacket::arrival_ms`]) arrived, read now on the clock that stamped
    /// it ([`arrival_age`](crate::types::arrival_age)). A decorator forwards
    /// it; an endpoint that stamps no arrival (a test double) states zero.
    fn arrival_age(&self, arrival_ms: u64) -> Duration;

    /// The bind's configured `queue_max`.
    fn queue_max(&self) -> usize;

    /// Snapshot of the live per-endpoint counters.
    fn counters(&self) -> UdpEndpointCounters;

    /// What carries its messages. An endpoint that wraps another forwards it.
    fn transport(&self) -> Transport {
        Transport::Udp
    }

    /// What a stream endpoint counts of its connections; `None` over UDP.
    fn stream_counters(&self) -> Option<StreamCounters> {
        None
    }

    /// Where a stream endpoint counts its connections by peer, and so where its node
    /// counts their messages; `None` over UDP. An endpoint that wraps another forwards
    /// it.
    fn traffic(&self) -> Option<Arc<Traffic>> {
        None
    }

    /// The buffer sizes the kernel granted this endpoint's socket. `None` for
    /// an endpoint with no kernel socket of its own (the simulated fabric, test
    /// doubles, logical sub-endpoints).
    fn socket_buffers(&self) -> Option<crate::types::SocketBuffers> {
        None
    }

    /// Install a delivery-time recording tap on this endpoint's inbox
    ///. Returns `false` when the impl has no tappable
    /// inbox — the recording decorator then falls back to recv-time recording.
    /// Concrete endpoints (real / simulated / loadgen mux) delegate to their
    /// `PacketQueue`; pure test doubles keep the default.
    fn install_recv_tap(&self, tap: crate::types::RecvTap) -> bool {
        let _ = tap;
        false
    }

    /// Install a send-time tap for re-emitted (retransmit / re-ACK / re-answer)
    /// datagrams and for sends a loss model drops — the outbound twin of
    /// [`install_recv_tap`](Self::install_recv_tap). Returns `false` when the
    /// impl neither re-emits nor drops below the recording layer (the recording
    /// decorator then simply records nothing extra). The loadgen mux and the
    /// simulated fabric override this.
    fn install_send_tap(&self, tap: crate::types::SendTap) -> bool {
        let _ = tap;
        false
    }

    /// Install the tap told of what this endpoint took and could not send, no
    /// connection to its peer opening. Returns `false` where a send needs none
    /// (UDP).
    fn install_unreached_tap(&self, tap: crate::types::UnreachedTap) -> bool {
        let _ = tap;
        false
    }

    /// Install the tap told of each connection that opens here, at once of one open
    /// already, and of what each peer writes. Returns `false` where none does (UDP). An
    /// endpoint that wraps another forwards it.
    fn install_peer_tap(&self, tap: crate::types::PeerTap) -> bool {
        let _ = tap;
        false
    }

    /// End the connections `which` says, each in order: what waits on it is written, then it
    /// is closed. Nothing over UDP. An endpoint that wraps another forwards it.
    fn close_connections(&self, which: crate::types::Closed) {
        let _ = which;
    }

    /// Once released, keep answering an in-dialog `OPTIONS` on this
    /// endpoint's dialogs with `200` for `hold`, where RFC 3261 §12.2.2 asks
    /// for a `481`: it models a UA that answers any `OPTIONS` without matching
    /// it to a dialog, so a keepalive never reveals the ended call. Returns
    /// `false` when the impl holds nothing past its release (every endpoint
    /// but the loadgen mux).
    fn answer_options_after_release(&self, hold: Duration) -> bool {
        let _ = hold;
        false
    }
}

/// Forwarding impl so a single bound endpoint can be **shared**: one owner is
/// boxed and moved into the consumer that drives the recv loop (e.g.
/// `B2buaCore::spawn`, which takes `Box<dyn UdpEndpoint>`), while clones of the
/// `Arc` feed read-only live getters elsewhere — notably the
/// `UdpTransportMetrics` `queue_depth`/`drops_tail_drop` proxies, which close
/// over the very endpoint the transport sends through. Every method delegates
/// to the inner; sharing the recv side is safe
/// because the underlying endpoints take `&self` and serialise internally
/// (the simulated `PacketQueue` and the real socket are both `Send + Sync`).
#[async_trait]
impl UdpEndpoint for std::sync::Arc<dyn UdpEndpoint> {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        (**self).send_to(buf, dst).await
    }
    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        (**self).send_on(buf, dst, recipient).await
    }
    async fn pass_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        origin: Origin<'_>,
        other: Option<SocketAddr>,
    ) -> Result<(), SendError> {
        (**self).pass_on(buf, dst, origin, other).await
    }
    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        (**self).reached_on(recipient, dst)
    }
    fn connection_of(&self, number: u64, peer: Option<&PeerName>) -> Option<ConnectionId> {
        (**self).connection_of(number, peer)
    }
    fn peer_at(&self, dst: SocketAddr) -> Option<PeerName> {
        (**self).peer_at(dst)
    }
    fn address_of(&self, name: &PeerName) -> Option<SocketAddr> {
        (**self).address_of(name)
    }
    fn is_open_to(&self, name: &PeerName, at: crate::types::OpenAt) -> bool {
        (**self).is_open_to(name, at)
    }
    async fn leave(&self) -> bool {
        (**self).leave().await
    }
    async fn close(&self) {
        (**self).close().await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        (**self).recv().await
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        (**self).try_recv()
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        (**self).peek_queued()
    }
    fn local_addr(&self) -> SocketAddr {
        (**self).local_addr()
    }
    fn queue_depth(&self) -> usize {
        (**self).queue_depth()
    }
    fn queue_wait(&self) -> std::time::Duration {
        (**self).queue_wait()
    }
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        (**self).arrival_age(arrival_ms)
    }
    fn queue_max(&self) -> usize {
        (**self).queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        (**self).counters()
    }
    fn transport(&self) -> Transport {
        (**self).transport()
    }
    fn stream_counters(&self) -> Option<StreamCounters> {
        (**self).stream_counters()
    }
    fn traffic(&self) -> Option<Arc<Traffic>> {
        (**self).traffic()
    }
    fn socket_buffers(&self) -> Option<crate::types::SocketBuffers> {
        (**self).socket_buffers()
    }
    fn install_recv_tap(&self, tap: crate::types::RecvTap) -> bool {
        (**self).install_recv_tap(tap)
    }
    fn install_send_tap(&self, tap: crate::types::SendTap) -> bool {
        (**self).install_send_tap(tap)
    }
    fn install_unreached_tap(&self, tap: crate::types::UnreachedTap) -> bool {
        (**self).install_unreached_tap(tap)
    }
    fn install_peer_tap(&self, tap: crate::types::PeerTap) -> bool {
        (**self).install_peer_tap(tap)
    }
    fn close_connections(&self, which: crate::types::Closed) {
        (**self).close_connections(which)
    }
    fn answer_options_after_release(&self, hold: Duration) -> bool {
        (**self).answer_options_after_release(hold)
    }
}

/// Abstraction over the SIP-signaling network.
#[async_trait]
pub trait SignalingNetwork: Send + Sync {
    /// Bind a UDP endpoint. The returned endpoint lives until dropped.
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError>;

    /// Bind a stream listener: the same endpoint, over connections. Refused by
    /// a network that carries none.
    async fn bind_stream(&self, opts: BindStreamOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        Err(BindError {
            reason: BindErrorReason::OsError,
            addr: opts.bind.addr,
            message: "this network carries no connections".to_string(),
        })
    }

    /// The connections it opens and accepts, for what is no SIP listener: the link of
    /// a front proxy and a worker ([`crate::link`]). `None` where it carries none.
    fn byte_streams(&self) -> Option<Arc<dyn ByteStreams>> {
        None
    }

    /// `endpoint`, bound with `opts` on this network's connections by its caller, as
    /// the network hands out its own: a decorator watches it as any other.
    fn adopt(&self, endpoint: Box<dyn UdpEndpoint>, opts: &BindUdpOpts) -> Box<dyn UdpEndpoint> {
        let _ = opts;
        endpoint
    }

    /// Drain packets that could not be delivered (simulated fabric only;
    /// real returns empty). Used by the layer-close audit.
    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket>;

    /// `Some(ms)` on the simulated fabric (its per-hop transit delay), `None`
    /// on real. The audit uses `None` to skip in-memory structural checks.
    fn transit_delay_ms(&self) -> Option<u64>;

    /// In-flight transit count (simulated only; real is always 0).
    fn in_flight(&self) -> i64;

    /// Adjust the in-flight counter (used by a buffered-send wrapper to keep
    /// the simulated quiescence wait accurate). No-op on real.
    fn bump_in_flight(&self, delta: i64);

    /// Live `(addr, depth)` for every bound endpoint (simulated only; real
    /// returns empty). Drives the layer-close queue-leak check.
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)>;

    /// The counters of every stream endpoint bound here, dropped ones included
    /// (simulated only). Drives the layer-close check of what connections lost.
    fn stream_counters(&self) -> Vec<(SocketAddr, StreamCounters)> {
        Vec::new()
    }

    /// Bounded wait until `in_flight` reaches 0 or `timeout` elapses. No-op on
    /// real (no in-memory transit to drain).
    async fn await_in_flight(&self, timeout: Duration);
}

/// Shared per-endpoint counters (the `UdpEndpointCounters` fields as live
/// atomics). Both the real recv task and the simulated `deliver` path bump
/// these; `snapshot` produces the public [`UdpEndpointCounters`].
#[derive(Debug, Default)]
pub struct Counters {
    pub enqueued: AtomicU64,
    pub tail_dropped: AtomicU64,
    pub pre_ingress_dropped: AtomicU64,
    pub pre_ingress_replies: AtomicU64,
    pub pre_ingress_reply_failures: AtomicU64,
    pub pre_ingress_panics: AtomicU64,
    pub send_would_block: AtomicU64,
    pub recv_errors: AtomicU64,
}

impl Counters {
    pub fn snapshot(&self) -> UdpEndpointCounters {
        UdpEndpointCounters {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            tail_dropped: self.tail_dropped.load(Ordering::Relaxed),
            pre_ingress_dropped: self.pre_ingress_dropped.load(Ordering::Relaxed),
            pre_ingress_replies: self.pre_ingress_replies.load(Ordering::Relaxed),
            pre_ingress_reply_failures: self.pre_ingress_reply_failures.load(Ordering::Relaxed),
            pre_ingress_panics: self.pre_ingress_panics.load(Ordering::Relaxed),
            send_would_block: self.send_would_block.load(Ordering::Relaxed),
            recv_errors: self.recv_errors.load(Ordering::Relaxed),
            kernel_rx_dropped: 0,
        }
    }
}
