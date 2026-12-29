//! Public network-layer types, in Rust / tokio idioms:
//!   - a peer is a [`std::net::SocketAddr`] everywhere.
//!   - a bind names a single `addr: SocketAddr` on [`BindUdpOpts`].
//!   - a datagram is `Bytes` (received) / `&[u8]` (borrowed on `send`).
//!   - `PreIngressHook` is an `Arc<dyn Fn ...>` so it is cheap to clone into
//!     the simulated fabric's routing table and into recorded summaries.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use sip_clock::Clock;
use sip_message::Bytes;

use crate::arrival::Arrival;
use crate::parse_guard::ParseOutcome;
pub use crate::queue::QueueLoad;
use crate::stream::PeerName;
use crate::stream::{PeerIdentity, PeerKey, QueuePlace, TrustZone};

/// One connection of a stream endpoint, by a number no other connection of that
/// endpoint ever has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionId {
    number: u64,
    /// Its authenticated peer: once the connection is gone, what was for it goes
    /// to that peer or to nobody.
    peer: Option<PeerKey>,
}

impl ConnectionId {
    pub const fn new(number: u64) -> Self {
        Self { number, peer: None }
    }

    pub(crate) const fn of_peer(number: u64, peer: Option<PeerKey>) -> Self {
        Self { number, peer }
    }

    /// Whether both are of one authenticated peer, or neither peer is known.
    pub fn is_of_the_peer_of(self, other: Self) -> bool {
        self.peer == other.peer
    }

    /// Whether its peer is authenticated.
    pub const fn is_of_a_known_peer(self) -> bool {
        self.peer.is_some()
    }

    pub const fn number(self) -> u64 {
        self.number
    }

    pub(crate) const fn peer(self) -> Option<PeerKey> {
        self.peer
    }
}

/// Whom a message is for, beside the address it goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipient {
    /// Whoever is on this connection.
    Connection(ConnectionId),
    /// This authenticated peer, on any connection of its own, and nobody else.
    Peer(PeerAt),
    /// Whom another proxy could not reach: where this one does not either, nobody else is
    /// asked ([`Unsent::may_leave_elsewhere`]).
    Handed(Handed),
}

/// Whose word a message is that a front proxy hands a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin<'a> {
    /// A peer nobody authenticated.
    Nobody,
    /// Such a peer, of this trust zone.
    InZone(&'a TrustZone),
    Peer(&'a Arc<PeerIdentity>),
    /// The proxy's own: the final of a request of the worker that no connection to its
    /// peer carried.
    Unreached,
    /// A message for a peer, as this proxy was to write it, for another proxy that serves
    /// the same outside address to write in its place. Any worker passes it on, where the
    /// one it is sent to is not linked.
    Elsewhere(&'a Handed),
}

impl Recipient {
    /// The authenticated peer it names.
    pub fn name(&self) -> Option<&PeerName> {
        match self {
            Self::Connection(_) => None,
            Self::Peer(peer) => Some(&peer.name),
            Self::Handed(handed) => handed.peer.as_ref(),
        }
    }
}

/// Where a message is to leave for as it is, one proxy having found nobody there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handed {
    /// Unknown where only its peer's name says where it is.
    pub to: Option<SocketAddr>,
    /// The authenticated peer it is for: over TLS always, over TCP never.
    pub peer: Option<PeerName>,
    /// As [`PeerAt::or_on`], stated by the worker that passes it on.
    pub or_on: Vec<SocketAddr>,
}

/// An authenticated peer, and which of the boxes that may prove its name is meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAt {
    pub name: PeerName,
    /// The address of the connection it was last heard on, if any: where a message
    /// finds nobody at the address it goes to, this one is preferred to the others of
    /// that name.
    pub last_at: Option<SocketAddr>,
    /// The other outside addresses of a front proxy it may be connected to, the door of
    /// its call being theirs too: one it is open at is taken before one is opened to it.
    pub or_on: Vec<SocketAddr>,
}

/// Which connections of a peer are meant, its name one several boxes may prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAt {
    /// This one.
    On(ConnectionId),
    /// Those from this address and port.
    Exactly(SocketAddr),
    /// Those from this address, whatever the port.
    From(IpAddr),
    Anywhere,
}

impl From<PeerName> for PeerAt {
    fn from(name: PeerName) -> Self {
        Self { name, last_at: None, or_on: Vec::new() }
    }
}

/// One received datagram, or one message of a connection, handed up from an
/// endpoint's inbound queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub raw: Bytes,
    pub src: SocketAddr,
    /// Arrival timestamp (ms) on the binding endpoint's [`BindUdpOpts::clock`]
    /// timeline. Behavioural input — the proxy ages dequeued packets off it to
    /// drive the self-gate's ELU arm — so an age MUST be taken against that
    /// same monotonic-anchored `Clock`: differencing it against a raw
    /// `SystemTime` reading folds unbounded wall-vs-monotonic drift into it.
    /// The endpoint reads it so
    /// ([`UdpEndpoint::arrival_age`](crate::UdpEndpoint::arrival_age)). `0`
    /// states no arrival.
    pub arrival_ms: u64,
    /// The parse of `raw` a pre-ingress hook made on the receive path
    /// ([`Arrival::parse`]). The consumer takes it and parses `raw` itself
    /// only when it is `None`, so a datagram is parsed once.
    pub parsed: Option<Box<ParseOutcome>>,
    /// The place a simulated network gave the datagram's arrival in its own
    /// order of the copies it carried, where it keeps one; `None` from a
    /// socket. An order, never a time.
    pub place: Option<u64>,
    /// The connection a stream endpoint received it on; `None` over UDP.
    pub connection: Option<ConnectionId>,
    /// The authenticated peer that sent it; `None` where the endpoint
    /// authenticates nobody.
    pub peer: Option<Arc<PeerIdentity>>,
    /// The trust zone of its sender where nobody authenticates it and the host tells
    /// zones apart; a front proxy's own word has none.
    pub zone: Option<TrustZone>,
    /// The authenticated peer a front proxy is asked to hand it to, and nobody else.
    /// Stated on the link of the two alone ([`crate::link`]).
    pub meant_for: Option<Box<PeerAt>>,
    /// The front proxy's own answer to a request that reached nobody, so of no peer
    /// ([`Origin::Unreached`]). To that proxy, a message that went nowhere: its own, which
    /// the link of a worker, now closed, did not carry, `meant_for` being the peer that
    /// sent it; or one of a worker for an outside address the proxy does not serve.
    pub unreached: bool,
    /// To a front proxy, a message another could not send, to leave from here as it is.
    pub handed: Option<Box<Handed>>,
    /// How many milliseconds before this message was taken its connection fell behind: the
    /// message waited that long at most, unread and then queued. Zero over UDP
    /// and for one that entered the queue while its connection was not behind.
    pub behind_ms: u32,
    /// The place it keeps in its connection's queue, none over UDP and in a
    /// clone. Once dropped, the connection may send one more.
    pub queued: QueuePlace,
}

impl UdpPacket {
    /// The datagram `raw` from `src` stamped `arrival_ms`, with no parse,
    /// no place and no connection.
    pub fn unparsed(raw: impl Into<Bytes>, src: SocketAddr, arrival_ms: u64) -> Self {
        Self {
            raw: raw.into(),
            src,
            arrival_ms,
            parsed: None,
            place: None,
            connection: None,
            peer: None,
            zone: None,
            meant_for: None,
            unreached: false,
            handed: None,
            behind_ms: 0,
            queued: QueuePlace::default(),
        }
    }
}

/// How long before `clock`'s reading now a datagram stamped `arrival_ms` on it
/// ([`UdpPacket::arrival_ms`]) arrived. Zero for `0`, which states no arrival,
/// and for a stamp ahead of the reading. The stamp and the reading are whole
/// milliseconds, so the age is within 1 ms of the time passed, over or under.
pub fn arrival_age(arrival_ms: u64, clock: &Clock) -> Duration {
    if arrival_ms == 0 {
        return Duration::ZERO;
    }
    let now_ms = u64::try_from(clock.now_ms()).unwrap_or(0);
    Duration::from_millis(now_ms.saturating_sub(arrival_ms))
}

/// How an inbound datagram fared at the receiving endpoint's inbox, recorded on
/// `SignalingNetworkEvent::RecvItem` at DELIVERY time so
/// the trace reflects the true wire even when the scenario body never reads the
/// packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvDisposition {
    /// Enqueued into the endpoint's inbox (the normal case).
    Delivered,
    /// Arrived but the bounded inbox was full — the app never saw it.
    InboxOverflow,
    /// Arrived after the endpoint closed its inbox — the app never saw it.
    InboxClosed,
    /// Arrived but the simulated packet-loss model discarded it (loadgen
    /// `--drop-rate`): modeled network loss.
    LossModel,
    /// Arrived but the per-call retransmit engine absorbed it as a duplicate
    /// (loadgen `--auto-retransmit`): infra dedup the app must not see.
    AbsorbedRetransmit,
    /// Demuxed to the CALL (token/dialog correlation succeeded) but no live
    /// logical endpoint accepted it — a picker miss or an endpointless slot
    ///. Rendered on the `ip:port#noendpoint` sub-lane;
    /// like an orphan it is ladder-only, never judged by the audit.
    Unrouted,
}

impl RecvDisposition {
    /// Whether the RFC audit judges the receiving UA against this arrival.
    /// `Delivered`/`InboxOverflow` are true arrivals at a live endpoint;
    /// `LossModel`/`AbsorbedRetransmit` are deliberately modeled as "the UA
    /// never saw it" (auditing on them would judge behaviour the loss model
    /// forbade), and `InboxClosed` arrivals postdate the endpoint (ladder-only,
    /// like an orphan).
    pub fn audit_visible(self) -> bool {
        matches!(self, RecvDisposition::Delivered | RecvDisposition::InboxOverflow)
    }
}

/// Delivery-time tap installed on an endpoint's inbox by the recording
/// decorator (sampled/recording calls only — the non-recording path never
/// installs one). Invoked with each inbound datagram + its disposition at the
/// moment the inbox accepts or rejects it, so arrival is observed independently
/// of whether the body ever calls `recv`.
pub type RecvTap = Arc<dyn Fn(&UdpPacket, RecvDisposition) + Send + Sync>;

/// Why an OUTBOUND datagram was re-emitted — the send-side twin of
/// [`RecvDisposition`]. The loadgen's retransmit engine (`--auto-retransmit`)
/// sends these BELOW the recording decorator (straight to the socket), so
/// without a [`SendTap`] they are invisible on the ladder even though they are
/// real frames on the wire. Projection-only: like the modeled-loss / absorbed
/// receive markers, a re-emit is never judged by the RFC audit (a re-emit is a
/// byte-identical retransmission the rules already dedup).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReEmitKind {
    /// A proactive Timer A/E/G retransmit of our own request or final response,
    /// still waiting for its response/ACK.
    Retransmit,
    /// Our ACK to an INVITE 2xx, re-sent because the peer retransmitted the 2xx
    /// (our first ACK was lost) — RFC 3261 §13.2.2.4.
    ReAck,
    /// Our non-INVITE response, re-sent because the peer retransmitted the
    /// request (our first response was lost).
    ReAnswer,
}

impl ReEmitKind {
    /// Short human tag for renderers (label suffix / badge text).
    pub fn tag(self) -> &'static str {
        match self {
            ReEmitKind::Retransmit => "re-emit: timer",
            ReEmitKind::ReAck => "re-ACK: dup 2xx",
            ReEmitKind::ReAnswer => "re-answer: dup req",
        }
    }
}

/// What an endpoint did below the recording decorator with an outbound
/// datagram — the send-side twin of [`RecvDisposition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendNote {
    /// Put on the wire again by the endpoint's retransmit engine.
    ReEmit(ReEmitKind),
    /// Handed to `send_to` and discarded by the simulated packet-loss model
    /// (loadgen `--drop-rate`, a simulated fabric's lost fate): never on the
    /// wire.
    LossModel,
}

/// Send-time tap installed on an endpoint by the recording decorator (sampled
/// calls only), the outbound twin of [`RecvTap`]: told of each datagram the
/// endpoint re-emits or its loss model drops, both below the recording.
pub type SendTap = Arc<dyn Fn(&[u8], SocketAddr, SendNote) + Send + Sync>;

/// A message an endpoint took, and that never left: no connection to its peer carried it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsent {
    pub message: Bytes,
    /// Where it was to go.
    pub to: SocketAddr,
    /// The authenticated peer it was for, if any.
    pub peer: Option<PeerName>,
    /// Nobody answered there, or nothing says where its peer is: another machine the
    /// network leads this endpoint's address to may reach it.
    pub may_leave_elsewhere: bool,
}

/// Told of each message an endpoint took and could not send.
pub type UnreachedTap = Arc<dyn Fn(Unsent) + Send + Sync>;

/// What shows whether the network leads the address of an endpoint to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sign {
    /// A connection opened, whoever opened it.
    Opened,
    /// Its peer wrote something on one, a message or not.
    Heard,
    /// This side closed those it had, its address being led elsewhere by then: told of the
    /// endpoint's own address.
    Left,
}

/// The connections of an endpoint closed at once, each in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// Those open now. Others open after.
    OpenNow,
    /// Every one, and none opens or is accepted any more. What waits on one being opened is
    /// told unanswered.
    ForGood,
}

/// Told of each [`Sign`], and of the address of the peer.
pub type PeerTap = Arc<dyn Fn(SocketAddr, Sign) + Send + Sync>;

/// Per-endpoint counters: the live atomics behind an endpoint, plus the
/// kernel's own drop count for a real socket, read at snapshot time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpEndpointCounters {
    pub enqueued: u64,
    pub tail_dropped: u64,
    pub pre_ingress_dropped: u64,
    pub pre_ingress_replies: u64,
    /// Pre-ingress replies the socket refused to send (see [`SendErrorKind`]).
    pub pre_ingress_reply_failures: u64,
    /// Datagrams whose pre-ingress hook panicked: each was accepted, and each
    /// is a hook defect.
    pub pre_ingress_panics: u64,
    /// Datagrams dropped because the socket could not take them without
    /// suspending the sender ([`SendErrorKind::WouldBlock`]): the send buffer
    /// was full. Non-zero means egress was throttled by the kernel; the
    /// datagrams are lost and SIP retransmission covers them.
    pub send_would_block: u64,
    /// Receives that failed on the socket (memory or buffers exhausted; an
    /// ICMP error on a connected socket). The receive pump reads on after each
    /// one.
    pub recv_errors: u64,
    /// Datagrams the kernel dropped before the receive pump read them, mostly
    /// on a full `SO_RCVBUF` (see [`crate::socket_stats::rx_dropped`]). Always 0
    /// for an endpoint with no kernel socket of its own.
    pub kernel_rx_dropped: u64,
}

/// The buffer sizes the kernel granted a bound socket, in bytes, as it reports
/// them back (doubled for its overhead, clamped at `rmem_max` / `wmem_max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketBuffers {
    pub recv: usize,
    pub send: usize,
}

/// SIP role(s) a bind serves. The audit framework's
/// per-rule dispatch intersects a rule's `subject` with a bind's declared
/// roles; a `proxy`-only rule does not run against a pure-UA bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UaRole {
    Uac,
    Uas,
    Proxy,
}

/// The set treated as "every role" — a bind that declares no roles, and rules
/// that apply everywhere, use this.
pub fn all_ua_roles() -> HashSet<UaRole> {
    HashSet::from([UaRole::Uac, UaRole::Uas, UaRole::Proxy])
}

/// What a pre-ingress hook decides for an arriving datagram, at arrival time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreIngressAction {
    /// Enqueue normally.
    Accept,
    /// Enqueue on the lane the consumer takes before every datagram that
    /// waits ([`PacketQueue::offer_ahead`](crate::queue::PacketQueue::offer_ahead)):
    /// a liveness probe, whose answer must not wait behind a backlog.
    AcceptAhead,
    /// Silently drop (counted as `pre_ingress_dropped`).
    Drop,
    /// Don't enqueue; send `datagram` to `to` (counted as
    /// `pre_ingress_replies`). The ingress brake's stateless 503 path, whose
    /// `to` is the request's response target (RFC 3261 §18.2.2).
    Reply { datagram: Vec<u8>, to: SocketAddr },
    /// End the connection it came on, nothing answered; a datagram is dropped.
    Close,
}

/// Arrival-time filter installed at `bind_udp`. Receives the datagram (its
/// bytes, and the parse it makes through [`Arrival::parse`], which the queued
/// packet carries on), the source address, and the inbound queue's load as
/// the datagram arrives. `Arc<dyn Fn>` so it clones into the simulated
/// routing table and recorded summaries.
pub type PreIngressHook =
    Arc<dyn Fn(&mut Arrival, SocketAddr, QueueLoad) -> PreIngressAction + Send + Sync>;

/// Options for `bind_udp`.
#[derive(Clone)]
pub struct BindUdpOpts {
    pub addr: SocketAddr,
    pub queue_max: usize,
    pub pre_ingress: Option<PreIngressHook>,
    /// `SO_REUSEPORT`. Honored by the real impl (socket2-built socket — see
    /// real.rs); ignored by the simulated fabric (one endpoint per addr).
    pub reuse_port: bool,
    /// SIP role(s) this bind serves. `None` → [`all_ua_roles`].
    pub roles: Option<HashSet<UaRole>>,
    /// Logical sub-lane label for recording: when
    /// several LOGICAL endpoints share one socket (loadgen mux legs — callee,
    /// alt), the recording decorator keys this bind's lane
    /// `"ip:port#<label>"` instead of the bare `ip:port`, so each leg is its
    /// own ladder column instead of all legs collapsing onto the socket.
    /// Ignored by the transports; recording-only.
    pub lane_label: Option<String>,
    /// `SO_SNDBUF` to request on the socket, in bytes. `None` leaves the
    /// kernel default (`net.core.wmem_default`). The kernel clamps the request
    /// to `net.core.wmem_max` and doubles it for its own overhead. A sender
    /// whose datagrams the kernel may hold for a while (an unresolved next
    /// hop, a stalled interface) wants this well above what one such hold can
    /// pin — see `docs/adr/0031`. Honored by the real impl only.
    pub send_buffer_bytes: Option<usize>,
    /// `SO_RCVBUF` to request on the socket, in bytes. `None` leaves the
    /// kernel default (`net.core.rmem_default`). The kernel clamps the request
    /// to `net.core.rmem_max` and doubles it. A datagram that arrives while the
    /// buffer is full is dropped by the kernel and counted only in
    /// [`UdpEndpointCounters::kernel_rx_dropped`]. Honored by the real impl
    /// only.
    pub recv_buffer_bytes: Option<usize>,
    /// Timeline this endpoint stamps [`UdpPacket::arrival_ms`] on. Share the
    /// process `Clock` with whoever ages those packets: two `Clock`s differ by
    /// a constant, a raw wall reading diverges from one without bound.
    pub clock: Clock,
}

impl BindUdpOpts {
    /// Minimal opts: an address and a bounded inbound queue, no pre-ingress
    /// hook, default roles, own arrival clock.
    pub fn new(addr: SocketAddr, queue_max: usize) -> Self {
        Self {
            addr,
            queue_max,
            pre_ingress: None,
            reuse_port: false,
            roles: None,
            lane_label: None,
            send_buffer_bytes: None,
            recv_buffer_bytes: None,
            clock: Clock::system(),
        }
    }

    /// Request `SO_SNDBUF` of `bytes` (see the `send_buffer_bytes` field).
    pub fn with_send_buffer(mut self, bytes: usize) -> Self {
        self.send_buffer_bytes = Some(bytes);
        self
    }

    /// Request `SO_RCVBUF` of `bytes` (see the `recv_buffer_bytes` field).
    pub fn with_recv_buffer(mut self, bytes: usize) -> Self {
        self.recv_buffer_bytes = Some(bytes);
        self
    }

    /// Stamp arrivals on `clock` (see the `clock` field) — the bind seam a
    /// consumer that ages packets uses to sit on one timeline with them.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Declare the logical sub-lane label (see the `lane_label` field).
    pub fn with_lane_label(mut self, label: impl Into<String>) -> Self {
        self.lane_label = Some(label.into());
        self
    }

    pub fn with_pre_ingress(mut self, hook: PreIngressHook) -> Self {
        self.pre_ingress = Some(hook);
        self
    }

    /// Request `SO_REUSEPORT` (recv-shard binds — every shard on the port must
    /// set it, including the first).
    pub fn with_reuse_port(mut self, on: bool) -> Self {
        self.reuse_port = on;
        self
    }

    pub fn with_roles(mut self, roles: HashSet<UaRole>) -> Self {
        self.roles = Some(roles);
        self
    }

    /// The declared roles, defaulting to [`all_ua_roles`].
    pub fn effective_roles(&self) -> HashSet<UaRole> {
        self.roles.clone().unwrap_or_else(all_ua_roles)
    }

    /// A clone-able, hook-free summary for recording (the `PreIngressHook`
    /// is not recordable).
    pub fn summary(&self) -> BindSummary {
        BindSummary {
            addr: self.addr,
            queue_max: self.queue_max,
            reuse_port: self.reuse_port,
            roles: self.effective_roles(),
            has_pre_ingress: self.pre_ingress.is_some(),
        }
    }
}

/// Recordable, hook-free projection of [`BindUdpOpts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindSummary {
    pub addr: SocketAddr,
    pub queue_max: usize,
    pub reuse_port: bool,
    pub roles: HashSet<UaRole>,
    pub has_pre_ingress: bool,
}

/// A packet the simulated fabric could not deliver (no endpoint bound at the
/// destination). Surfaced by `drain_undeliverable` and the layer-close audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndeliveredPacket {
    pub raw: Vec<u8>,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub timestamp_ms: u64,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindErrorReason {
    /// The simulated fabric already has an endpoint at this address.
    AlreadyBound,
    /// The OS holds the address for another socket (`EADDRINUSE`). Transient
    /// during a same-node process handover — callers may wait for release.
    AddrInUse,
    /// Any other OS-level bind failure.
    OsError,
    /// A multiplexing network holds back what the bind would claim (a
    /// per-call key released by a failed call) for a while; retry later.
    HeldBack,
}

/// Failure binding a UDP endpoint.
#[derive(Debug, Clone, thiserror::Error)]
#[error("bind {addr} failed ({reason:?}): {message}")]
pub struct BindError {
    pub reason: BindErrorReason,
    pub addr: SocketAddr,
    pub message: String,
}

impl BindError {
    /// True when the address is currently held by another socket — the one
    /// bind failure that is retryable (the holder may be a predecessor process
    /// still draining). Structured so callers never string-match the message.
    pub fn is_addr_in_use(&self) -> bool {
        matches!(self.reason, BindErrorReason::AlreadyBound | BindErrorReason::AddrInUse)
    }
}

/// Why a datagram did not leave — the structural axis, so a caller never
/// string-matches an OS message to tell an oversize message from a dead peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SendErrorKind {
    /// `EMSGSIZE`: the datagram exceeds what this path accepts whole. On a
    /// socket pinned to fragment (ADR-0027) this means the message is over
    /// the largest UDP payload ([`crate::max_udp_payload`]), not merely over
    /// the path MTU.
    MessageTooLong,
    /// `ENETUNREACH` / `EHOSTUNREACH` / `ECONNREFUSED`: no route to the peer,
    /// or the peer's port answered with an ICMP rejection.
    Unreachable,
    /// `EAGAIN`: the socket's send buffer is full, so taking the datagram
    /// would have suspended the sender. The datagram is dropped instead — an
    /// endpoint never waits on the transport (see `docs/adr/0031`).
    WouldBlock,
    /// No connection is open with the peer, and the send may not open one.
    NotConnected,
    /// Everything else — buffer exhaustion, a filter's `EPERM`, a closed fd.
    #[default]
    Other,
}

impl SendErrorKind {
    /// Classify an OS send failure by its errno. An error carrying no errno
    /// (a simulated fabric's refusal) is [`Self::Other`], unless it states
    /// `WouldBlock` itself.
    pub fn of(err: &std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return SendErrorKind::WouldBlock;
        }
        match err.raw_os_error() {
            Some(libc::EMSGSIZE) => SendErrorKind::MessageTooLong,
            Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ECONNREFUSED) => {
                SendErrorKind::Unreachable
            }
            Some(libc::EAGAIN) => SendErrorKind::WouldBlock,
            _ => SendErrorKind::Other,
        }
    }

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            SendErrorKind::MessageTooLong => "message_too_long",
            SendErrorKind::Unreachable => "unreachable",
            SendErrorKind::WouldBlock => "would_block",
            SendErrorKind::NotConnected => "not_connected",
            SendErrorKind::Other => "other",
        }
    }
}

/// Failure sending a datagram.
#[derive(Debug, Clone, thiserror::Error)]
#[error("send failed: {message}")]
pub struct SendError {
    pub message: String,
    /// Why it failed, structurally — [`SendErrorKind::Other`] where the sender
    /// has no errno to classify.
    pub kind: SendErrorKind,
}

impl SendError {
    /// A send failure carrying only a reason string — the simulated fabric's
    /// shape, where no errno exists.
    pub fn stated(message: impl Into<String>) -> Self {
        Self { message: message.into(), kind: SendErrorKind::Other }
    }
}

impl From<std::io::Error> for SendError {
    fn from(err: std::io::Error) -> Self {
        Self { message: err.to_string(), kind: SendErrorKind::of(&err) }
    }
}

#[cfg(test)]
mod send_error_tests {
    use super::*;

    fn os(errno: i32) -> SendError {
        SendError::from(std::io::Error::from_raw_os_error(errno))
    }

    /// An oversize datagram is told apart from a dead peer by errno, never by
    /// the OS message text (ADR-0027 X3).
    #[test]
    fn the_errno_names_the_failure_not_the_message_text() {
        assert_eq!(os(libc::EMSGSIZE).kind, SendErrorKind::MessageTooLong);
        assert_eq!(os(libc::EHOSTUNREACH).kind, SendErrorKind::Unreachable);
        assert_eq!(os(libc::ENETUNREACH).kind, SendErrorKind::Unreachable);
        assert_eq!(os(libc::ECONNREFUSED).kind, SendErrorKind::Unreachable);
        assert_eq!(os(libc::EAGAIN).kind, SendErrorKind::WouldBlock);
        assert_eq!(
            SendError::from(std::io::Error::from(std::io::ErrorKind::WouldBlock)).kind,
            SendErrorKind::WouldBlock
        );
        assert_eq!(os(libc::ENOBUFS).kind, SendErrorKind::Other);
    }

    /// A failure with no errno behind it — the simulated fabric's refusal —
    /// classifies as `Other` rather than guessing.
    #[test]
    fn a_stated_refusal_carries_no_errno_claim() {
        assert_eq!(SendError::stated("no route in the fabric").kind, SendErrorKind::Other);
        assert_eq!(
            SendError::from(std::io::Error::other("not an OS failure")).kind,
            SendErrorKind::Other
        );
    }

    #[test]
    fn every_kind_has_a_distinct_metric_label() {
        let labels = [
            SendErrorKind::MessageTooLong.label(),
            SendErrorKind::Unreachable.label(),
            SendErrorKind::Other.label(),
        ];
        assert_eq!(labels.len(), std::collections::HashSet::from(labels).len());
    }
}

#[cfg(test)]
mod arrival_age_tests {
    use super::*;

    #[test]
    fn a_stamp_ages_on_its_clock_and_none_or_one_ahead_of_it_ages_nothing() {
        let clock = Clock::test_at(10_000);
        let past = arrival_age(7_000, &clock);
        assert!((3_000..4_000).contains(&past.as_millis()), "{past:?}");
        assert_eq!(arrival_age(0, &clock), Duration::ZERO, "no stamp");
        assert_eq!(arrival_age(3_600_000, &clock), Duration::ZERO, "ahead of the clock");
    }
}
