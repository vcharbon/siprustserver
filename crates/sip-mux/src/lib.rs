//! Multiplexed SIP transport — a SIPp-style replacement for one-socket-per-call.
//!
//! # Shape
//!
//! A [`MuxCore`] owns a small, fixed set of **named endpoints**, each = exactly
//! one datagram endpoint on the underlying fabric with a dispatcher recv-loop.
//! Endpoint specs sharing an address share its one endpoint (the shared
//! caller/callee layout, for a SUT that returns each new leg to the ip:port
//! that originated the call).
//! The fabric is a [`SignalingNetwork`] seam: real UDP by default
//! ([`MuxCore::bind`]), or any other impl — notably the simulated network under
//! the paused-clock test lane — via [`MuxCore::bind_on`]. Each endpoint
//! multiplexes *many* concurrent dialogs, routing inbound datagrams to the
//! right call's inbox by dialog identity. So O(endpoints) sockets regardless of
//! CPS — no fd / ephemeral-port exhaustion, and the SUT routes the callee leg
//! to a **static** address (its own config), never a dynamic per-call one.
//!
//! # Module map
//!
//! - `correlation` — how the per-call token travels through the SUT
//!   (pluggable per run: relayed header, To-user, or the caller's From user).
//! - `datagram` — one datagram as the stores and watchers below read it:
//!   sniffed once, copied once for every store that keeps it.
//! - `demux` — the inbound path. Precedence per datagram: (1) **known
//!   Call-ID** (our UAC dialog, or a UAS dialog after its first request) — this
//!   tier demuxes EVERY in-dialog datagram with no token and no R-URI
//!   cooperation; (2) **correlation token** — an initial INVITE spawning a new
//!   leg (the SUT carries the token unchanged onto every originated leg, so
//!   callee and transfer-target legs share one token), assigned within the
//!   call by the scenario's [`LegPicker`] (compiled shapes) or consumable
//!   [`ClaimRule`]s (data-driven scenarios); (3) orphan
//!   (count + bounded-sample + drop — never queued, never silent).
//! - `endpoint` — the per-call [`SignalingNetwork`] view ([`MuxNetwork`]) and
//!   each leg's endpoint. Every per-call endpoint deregisters its keys on
//!   `Drop`; a reaper sweeps pending-UAS entries whose leg never arrived.
//! - `loss` — per-call loss injection: the random faults a call's seed draws,
//!   one message lost by name ([`sip_net_testkit::NamedLoss`]) and the
//!   deterministic, test-owned [`TargetedDrop`].
//! - `retransmit` — opt-in per-call SIP transaction engine (Timer A/E/G)
//!   recovering modeled loss.
//! - `rtt` — per-endpoint SIP round-trip timing (request → 100 / 18x /
//!   final, 2xx → ACK), on whenever the call's network has an [`RttSink`].
//! - `taps` — each endpoint's round-trip tracker and the call's [`WireTap`].
//! - `stats` — process-wide counters + Prometheus rendering.
//!
//! # Key lifetime (shared sockets, reused keys)
//!
//! A SUT may still retransmit a leg of a call after that call ended, so a key
//! and its Call-IDs are never handed on blindly:
//! - a Call-ID a call's endpoint releases is held back for [`RELEASE_HOLD`]
//!   (64·T1): an INVITE on it is a `released` orphan, never token-routed;
//! - a call that has a caller accepts legs only once that caller has sent its
//!   first INVITE; a leg before it is an `early` orphan. A call open from its
//!   bind ([`CallRouting::open_from_bind`]) takes such a leg: a new leg of an
//!   earlier call on its keys is then held back by the key's cooling alone;
//! - a key whose call ended not clean cools for [`RELEASE_HOLD`]
//!   ([`MuxNetwork::release_keys`] for every key of a call,
//!   [`MuxCore::release_key`] for one), or for as long as its user states
//!   ([`MuxNetwork::cool_keys`]); a bind claiming it meanwhile fails
//!   with `BindErrorReason::HeldBack`, checked under the registry lock in the
//!   step that would claim it. A key whose call ended clean is reusable at
//!   once; a cooling ends at its deadline, which no call's clean
//!   [`MuxNetwork::release_keys`] moves, while [`MuxCore::release_key`],
//!   for a key one call alone holds, ends it when clean;
//! - a released Call-ID keeps, for the same hold, the finals its agent sent:
//!   a retransmitted request draws its final again (`late_answer`).
//!
//! A new INVITE on a Call-ID a caller owns (a SUT reusing the dialog's Call-ID
//! for a new leg, against RFC 3261 §8.1.1.4) is a `call_id_reuse` orphan.
//!
//! # What a user of the mux holds to
//!
//! - **A call that did not end clean releases its keys not clean.** The
//!   Call-ID hold stops only what reuses an ended dialog's Call-ID. A new leg
//!   the SUT dials late for an ended call carries a new Call-ID and, on a
//!   reused key, reaches the key's next holder. A call whose every leg ended
//!   by completed exchanges releases clean; any other releases not clean
//!   ([`MuxNetwork::release_keys`]) before its endpoints drop, and a bind
//!   refused `HeldBack` waits for the hold to pass, then binds again.
//! - **A user that picks each leg itself binds one receiver per address per
//!   call, with no claim and no picker.** The mux then picks the call and the
//!   user the leg within it: a claim matches a prefix of the leg's
//!   Request-URI user and fires once.
//! - **Behind a SUT that keeps the Call-ID (a proxy), callers and called
//!   parties bind on separate sockets.** On one socket a Call-ID reaches one
//!   dialog, the caller's: the called side's leg on that Call-ID is a
//!   `call_id_reuse` orphan.
//!
//! Recording sits *after* the UDP/demux layer, per sampled call: the existing
//! `AgentBinder::with_network(mux, …, record)` wraps a per-call endpoint with
//! the recording fake layer — free when off.

mod buffers;
pub mod catalogue;
pub mod connections;
mod correlation;
mod datagram;
mod demux;
pub use demux::{RELEASED_FINAL, RELEASED_REQUEST};
mod endpoint;
mod late_answer;
mod late_final;
mod late_request;
mod loss;
pub mod nofile;
mod registry;
mod retransmit;
mod routing;
mod rtt;
#[cfg(test)]
mod runtime_tests;
mod stats;
mod strays;
mod supervision;
mod tally;
mod taps;
mod tee;
pub mod timers;
mod turned_away;

pub use correlation::Correlation;
pub use datagram::Datagram;
pub use endpoint::MuxNetwork;
pub use routing::CallRouting;
// The data-driven claim rules live in their shared home, `scenario-harness`
// (like the LegPicker below); the mux consumes them as its claim demux tier.
pub use loss::{DropDir, NetFaults, TargetedDrop};
pub use retransmit::RELEASE_HOLD;
pub use rfc_rules::loss::Fate;
pub use rtt::{Exchange, RttSink};
pub use scenario_harness::claim::ClaimRule;
pub use stats::MuxStats;
pub(crate) use stats::OrphanReason;
pub use tally::{ArrowKey, ArrowStat, CallMessages, CallTally, LateSink, SUT_LANE};
pub use taps::{CopyTap, Dir, Lane, Side, WireTap};
pub use tee::TeeTap;

use late_answer::SentAnswers;
use late_final::SentInvites;
use loss::DropModel;
use registry::SocketRegistry;
use retransmit::CallTxns;
use strays::Strays;
use taps::Taps;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use scenario_harness::SystemSides;
use sip_clock::Clock;
use sip_net::queue::PacketQueue;
use sip_net::{BindUdpOpts, RealSignalingNetwork, SignalingNetwork, UdpEndpoint};
// Monotonic time rides `tokio::time` so the pending-slot deadlines and the reap
// sweep move with the (possibly paused) runtime clock — under `start_paused` a
// `std::time::Instant` would barely advance and the reaper would go inert.
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The leg picker of `scenario-harness` this mux's second demux tier asks,
/// the one its multi-callee facility (`scenario_harness::callee_group`) asks.
pub use scenario_harness::legpick::{
    labelled_prefix_leg_picker, labelled_prefix_leg_picker_defaulting, prefix_leg_picker, LegInfo,
    LegPicker,
};

/// Whether an endpoint originates calls (UAC) or receives them (UAS). On a
/// defined endpoint ([`EndpointSpec`]) this is the DEFAULT for binds the call's
/// [`CallRouting`] does not declare; each per-call bind resolves its own role,
/// so a shared-vantage socket (the pcap mux cut: the SUT dials new legs back to
/// the ip:port that originated leg A) carries both on one addr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Caller: registers its dialog by the Call-ID sniffed from its outbound
    /// INVITE; receives responses + in-dialog by that Call-ID.
    Caller,
    /// Callee: registers a correlation token at bind; the SUT-delivered initial
    /// INVITE is matched by token, then promoted to its Call-ID.
    Callee,
}

/// A registry key owned by one endpoint (removed on its `Drop`).
#[derive(Debug, Clone)]
pub(crate) enum Key {
    /// A dialog's Call-ID, shared with the registry entries that hold it.
    CallId(Arc<str>),
    /// A receiver registered under `token`, identified by the call instance
    /// `owner` that bound it and by the `bind` that made it, unique in the
    /// mux: `Drop` removes exactly this receiver from a possibly-shared slot,
    /// whatever label another receiver of the slot carries, and a slot
    /// another call holds under the same token is never touched.
    Token { token: String, owner: u64, bind: u64 },
}

/// Everything the inbound route path needs to hand a datagram to one call: its
/// inbox, its loss model (applied above the retransmit engine), its optional
/// retransmit engine (present iff `--auto-retransmit` is on for the call) and
/// its optional taps (present iff the call has an [`RttSink`] or a [`WireTap`]).
#[derive(Clone)]
pub(crate) struct Delivery {
    /// Whether the endpoint opened the dialog (its Call-ID minted by the
    /// endpoint's agent), as against a leg it took.
    pub(crate) caller: bool,
    pub(crate) queue: Arc<PacketQueue>,
    pub(crate) drop: Arc<DropModel>,
    pub(crate) txns: Option<Arc<CallTxns>>,
    pub(crate) taps: Option<Arc<Taps>>,
    /// The INVITE holds of the endpoint the dialog reaches, made with its
    /// bind and told of each final it takes: every INVITE it sends, on a
    /// dialog it opened or on a leg it took.
    pub(crate) invites: Option<Arc<SentInvites>>,
    /// The finals the endpoint's agent sent, told of each ACK delivered.
    pub(crate) answers: Arc<SentAnswers>,
}

/// One receiver bound on a socket: an inbox + its label (the agent name a
/// [`LegPicker`] returns) + the keyset its `Drop` drains + the loss/retransmit
/// state the inbound path applies once the leg arrives.
pub(crate) struct ReceiverEntry {
    pub(crate) label: String,
    /// The bind that made this receiver, unique in the mux: what its
    /// endpoint's leave matches.
    pub(crate) bind: u64,
    pub(crate) queue: Arc<PacketQueue>,
    pub(crate) keyset: Arc<Mutex<Vec<Key>>>,
    pub(crate) drop: Arc<DropModel>,
    pub(crate) txns: Option<Arc<CallTxns>>,
    pub(crate) taps: Option<Arc<Taps>>,
    pub(crate) answers: Arc<SentAnswers>,
    /// The INVITEs its endpoint sent on the dialogs it took.
    pub(crate) invites: Arc<SentInvites>,
    /// The scenario-declared claim this receiver holds over its inbound
    /// initial INVITE (claim-mode slots only — all receivers of a slot either
    /// carry a claim or none do, enforced at bind).
    pub(crate) claim: Option<ClaimRule>,
    /// Set when this receiver's claim fires — a claim is consumed exactly
    /// once; later INVITEs never re-match it.
    pub(crate) claimed: bool,
}

/// All receivers for one call on one socket, sharing the call token. Usually a
/// single receiver; >1 only when a scenario binds several endpoints on the same
/// port, in which case `picker` (compiled shapes) or the receivers' claims
/// (data-driven scenarios) disambiguate each arriving leg.
pub(crate) struct CallSlot {
    pub(crate) receivers: Vec<ReceiverEntry>,
    /// Scenario-owned disambiguation, used iff `receivers.len() > 1`.
    pub(crate) picker: Option<LegPicker>,
    /// The owning call instance ([`MuxNetwork`] id). Claims are scoped
    /// `(token, rule)`, never global: a SECOND call registering the same token
    /// (To-user correlation + intentionally shared callee numbers) is an
    /// explicit bind failure + `token_collision` count — never a shared slot
    /// that could misdeliver a leg.
    pub(crate) owner: u64,
    /// Whether this slot resolves legs by claims (true) or by count/picker
    /// (false); fixed by the first receiver, mixing is a bind error.
    pub(crate) claim_mode: bool,
    /// ArrivalOrder claims fired so far in this token scope — the ordinal
    /// [`ClaimRule::ArrivalOrder`] consumes. Only order-claimed legs advance
    /// it (specifically-claimed legs, retransmissions and unclaimed strays
    /// never shift it), so order claims stay stable however the SUT
    /// interleaves the other legs.
    pub(crate) order_fired: usize,
    /// Set once any leg has arrived — the reaper then leaves the slot alone
    /// (a live call may outlast the pending deadline), so only never-arrived
    /// legs are swept.
    pub(crate) arrived: bool,
    pub(crate) deadline: Instant,
    /// The owning call's caller state: legs wait for its INVITE.
    pub(crate) gate: Arc<CallGate>,
    /// The call's further keys, each an alias of the slot's token in the
    /// socket's registry for as long as the slot lives.
    pub(crate) keys: Vec<String>,
}

/// One call's caller state, shared by every endpoint its [`MuxNetwork`] binds.
#[derive(Default)]
pub(crate) struct CallGate {
    /// The call's routing states it open from its bind.
    pub(crate) open_from_bind: bool,
    /// The call bound a caller endpoint.
    pub(crate) has_caller: AtomicBool,
    /// The call's caller has sent its INVITE.
    pub(crate) invite_sent: AtomicBool,
}

impl CallGate {
    /// Whether the call accepts legs: it is open from its bind, it has no
    /// caller, or its caller has sent its first INVITE (a leg before that is
    /// taken for one of an earlier call on the key).
    pub(crate) fn open(&self) -> bool {
        self.open_from_bind
            || !self.has_caller.load(Ordering::Relaxed)
            || self.invite_sent.load(Ordering::Acquire)
    }
}

/// One defined endpoint = one fabric endpoint + dispatcher + per-socket registry.
pub(crate) struct MuxSocket {
    pub(crate) addr: SocketAddr,
    pub(crate) role: Role,
    /// Called as `endpoint.as_ref()`, here and wherever the mux holds the
    /// fabric endpoint: the trait's impl for the `Arc` would box every
    /// call's future a second time.
    pub(crate) endpoint: Arc<dyn UdpEndpoint>,
    pub(crate) reg: Mutex<SocketRegistry>,
    pub(crate) correlation: Correlation,
    pub(crate) queue_max: usize,
    pub(crate) stats: Arc<MuxStats>,
    /// The shared loadgen clock — stamps inbound `UdpPacket::arrival_ms` (ordering
    /// hint only; `seq` is the authority) so the mux reads no raw `SystemTime`.
    pub(crate) clock: Clock,
    /// What the mux does with a request that reaches no known dialog.
    pub(crate) strays: Arc<Strays>,
    /// The runtime that drives the endpoint: a connection a call opens is every call's, and
    /// lives there.
    pub(crate) runtime: tokio::runtime::Handle,
    _dispatcher: JoinHandle<()>,
}

/// The process-wide multiplexer: the fixed set of endpoints + shared stats +
/// the pending-entry reaper.
pub struct MuxCore {
    pub(crate) endpoints: HashMap<SocketAddr, Arc<MuxSocket>>,
    stats: Arc<MuxStats>,
    pub(crate) pending_ttl: Duration,
    /// Requested spec address → the bound local address.
    bound: HashMap<SocketAddr, SocketAddr>,
    /// From-user keys whose call ended not ok, until their hold deadline.
    cooling: Arc<Mutex<HashMap<String, Instant>>>,
    /// Mints each per-call [`MuxNetwork`]'s owner id — the call-instance scope
    /// that keeps token slots (and their claims) from ever spanning two calls.
    call_seq: AtomicU64,
    /// Mints each receiver's bind id, the identity its endpoint's leave
    /// matches.
    bind_seq: AtomicU64,
    /// What every socket does with a request that reaches no known dialog.
    strays: Arc<Strays>,
    /// Where the system takes SIP from each party on connections; unset over UDP alone.
    sides: OnceLock<SystemSides>,
    _reaper: JoinHandle<()>,
}

/// One endpoint to open.
pub struct EndpointSpec {
    pub addr: SocketAddr,
    pub role: Role,
}

/// Bound on each defined endpoint's socket-level inbox (the pre-demux queue the
/// fabric's recv pump feeds, drained by the dispatcher into per-call inboxes).
/// One endpoint carries EVERY concurrent call's traffic, so it is much deeper
/// than the per-call `queue_max`.
const DISPATCH_QUEUE_MAX: usize = 4096;

impl MuxCore {
    /// Open every endpoint on the REAL network + dispatcher and start the
    /// reaper — the production/bin path. `queue_max` bounds each call's inbox;
    /// `orphan_sample_cap` bounds stored orphan samples.
    pub async fn bind(
        specs: Vec<EndpointSpec>,
        correlation: Correlation,
        queue_max: usize,
        orphan_sample_cap: usize,
        pending_ttl: Duration,
        clock: Clock,
    ) -> std::io::Result<Arc<Self>> {
        Self::bind_on(
            &RealSignalingNetwork::new(),
            specs,
            correlation,
            queue_max,
            orphan_sample_cap,
            pending_ttl,
            clock,
        )
        .await
    }

    /// [`bind`](Self::bind) over an explicit fabric — the transport seam. Pass
    /// the `SimulatedSignalingNetwork` (shared with the in-process SUT's
    /// harness) to run the REAL driver + mux + demux + loss-model stack under a
    /// paused clock with no real sockets; the loss/retransmit knobs sit ABOVE
    /// this seam and behave identically on either fabric.
    ///
    /// Each distinct REQUESTED address is bound once: specs naming one address
    /// (a shared caller/callee layout, port 0 included) share its endpoint, and
    /// the FIRST spec's role is that endpoint's default for binds a call's
    /// [`CallRouting`] leaves undeclared. [`local_addr`](Self::local_addr)
    /// resolves a requested address to the bound one.
    pub async fn bind_on(
        fabric: &dyn SignalingNetwork,
        specs: Vec<EndpointSpec>,
        correlation: Correlation,
        queue_max: usize,
        orphan_sample_cap: usize,
        pending_ttl: Duration,
        clock: Clock,
    ) -> std::io::Result<Arc<Self>> {
        let stats = Arc::new(MuxStats::new(orphan_sample_cap));
        let strays = Arc::new(Strays::default());
        let mut endpoints = HashMap::new();
        let mut bound = HashMap::new();
        for spec in specs {
            if bound.contains_key(&spec.addr) {
                continue;
            }
            let opts = buffers::with_mux_buffers(BindUdpOpts::new(spec.addr, DISPATCH_QUEUE_MAX));
            let endpoint: Arc<dyn UdpEndpoint> =
                Arc::from(fabric.bind_udp(opts).await.map_err(|e| {
                    std::io::Error::other(format!("mux bind {}: {}", e.addr, e.message))
                })?);
            buffers::warn_if_clamped(endpoint.as_ref());
            let local = endpoint.local_addr();
            let clock = clock.clone();
            let mux = Arc::new_cyclic(|weak: &std::sync::Weak<MuxSocket>| {
                let dispatcher = tokio::spawn(demux::dispatch_loop(weak.clone(), endpoint.clone()));
                MuxSocket {
                    addr: local,
                    role: spec.role,
                    endpoint: endpoint.clone(),
                    reg: Mutex::new(SocketRegistry::default()),
                    correlation: correlation.clone(),
                    queue_max,
                    stats: stats.clone(),
                    clock,
                    strays: strays.clone(),
                    runtime: tokio::runtime::Handle::current(),
                    _dispatcher: dispatcher,
                }
            });
            endpoints.insert(local, mux);
            bound.insert(spec.addr, local);
        }
        let cooling = Arc::new(Mutex::new(HashMap::new()));
        let reaper = tokio::spawn(demux::reap_loop(
            endpoints.values().cloned().collect::<Vec<_>>(),
            stats.clone(),
            pending_ttl,
            cooling.clone(),
        ));
        Ok(Arc::new(Self {
            endpoints,
            stats,
            pending_ttl,
            bound,
            cooling,
            call_seq: AtomicU64::new(0),
            bind_seq: AtomicU64::new(0),
            strays,
            sides: OnceLock::new(),
            _reaper: reaper,
        }))
    }

    /// The local address the endpoint requested at `requested` is bound on
    /// (they differ for a port-0 request); `None` when no spec requested it.
    pub fn local_addr(&self, requested: SocketAddr) -> Option<SocketAddr> {
        self.bound.get(&requested).copied()
    }

    /// Release a from-user or further `key` as the one call holding it ends.
    /// A call that ended not ok may leave a leg outstanding at the SUT, so its
    /// key cools for [`RELEASE_HOLD`]; a clean call leaves none, so its
    /// release ends the key's cooling and the key is free at once.
    pub fn release_key(&self, key: &str, clean: bool) {
        if clean {
            self.cooling.lock().unwrap().remove(key);
        } else {
            self.cool([key], RELEASE_HOLD);
        }
    }

    /// Cool each of `keys` for `hold` from now, under one lock and one
    /// deadline. A key that cools for longer already keeps its deadline.
    pub(crate) fn cool<'a>(&self, keys: impl IntoIterator<Item = &'a str>, hold: Duration) {
        let mut g = self.cooling.lock().unwrap();
        let deadline = Instant::now() + hold;
        for key in keys {
            let until = g.entry(key.to_string()).or_insert(deadline);
            *until = deadline.max(*until);
        }
    }

    /// Whether `key` is cooling (its previous call ended not ok within
    /// [`RELEASE_HOLD`]); a `true` is counted in `key_cooling`.
    pub fn key_cooling(&self, key: &str) -> bool {
        let mut g = self.cooling.lock().unwrap();
        let cooling = match g.get(key) {
            Some(deadline) if *deadline > Instant::now() => true,
            Some(_) => {
                g.remove(key);
                false
            }
            None => false,
        };
        if cooling {
            self.stats.key_cooling.fetch_add(1, Ordering::Relaxed);
        }
        cooling
    }

    /// When `key`'s cooling ends, while it cools: the instant a bind
    /// claiming it is refused `HeldBack` until. Counts nothing.
    pub fn cooling_until(&self, key: &str) -> Option<Instant> {
        let g = self.cooling.lock().unwrap();
        g.get(key).copied().filter(|deadline| *deadline > Instant::now())
    }

    /// Hand every orphan to `observer` as it is counted, with its reason's
    /// label (the `reason` of `mux_orphans_total`) and its datagram, and
    /// every arrival a released call's hold-back answers or absorbs, labelled
    /// [`RELEASED_REQUEST`] or [`RELEASED_FINAL`] and counted as before: the
    /// observer sees each datagram no running call takes. It runs in the
    /// dispatcher, at times under the socket's registry lock: an observer
    /// neither blocks nor enters the mux. One observer per mux: a second is
    /// refused (`false`).
    pub fn on_orphan(&self, observer: impl Fn(&str, &[u8]) + Send + Sync + 'static) -> bool {
        self.stats.observe_orphans(Box::new(observer))
    }

    /// From now on, a request outside any dialog (no To tag, not an ACK), of
    /// any method, on a Call-ID that no dialog of the socket holds and no
    /// call released, reaches the live call whose key it carries, as an
    /// initial INVITE does: where that call has one receiver on the socket
    /// and takes legs, the request is delivered to it and its Call-ID becomes
    /// that receiver's dialog. Any other request on an unknown Call-ID stays
    /// an orphan, as it is by default.
    pub fn route_by_key(&self) {
        self.strays.route_by_key();
    }

    /// From now on, a request that reaches no call and no hold-back draws
    /// the response of a UA that knows no such call: a `404` outside a
    /// dialog, a `481` inside one, nothing to an ACK; it is still counted
    /// and observed as the orphan it is. Off by default: it draws nothing.
    /// Beside [`route_by_key`](Self::route_by_key), a request that call
    /// takes by its key is never refused; one bearing a live call's key that
    /// the call does not take (it has several receivers on the socket, or
    /// takes no leg yet) is an orphan, refused as any other.
    pub fn refuse_uncorrelated(&self) {
        self.strays.refuse();
    }

    /// All bound endpoint addresses (handy for tests).
    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.endpoints.keys().copied().collect()
    }

    /// Name the load stream every mux series carries (`main` until set; set
    /// once).
    pub fn set_stream(&self, stream: &str) {
        self.stats.set_stream(stream);
    }

    pub fn stats(&self) -> &Arc<MuxStats> {
        &self.stats
    }

    /// Live registry size across all endpoints (leak canary — should track
    /// in-flight calls). Counts every live receiver across all call slots, the
    /// promoted Call-IDs and the calls' further keys.
    pub fn registry_size(&self) -> usize {
        self.endpoints
            .values()
            .map(|e| {
                let g = e.reg.lock().unwrap();
                let receivers: usize = g.by_token.values().map(|s| s.receivers.len()).sum();
                g.by_call_id.len() + receivers + g.aliases.len()
            })
            .sum()
    }
}
