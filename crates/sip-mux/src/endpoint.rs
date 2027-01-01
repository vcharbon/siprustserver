//! The per-call face of the mux: [`MuxNetwork`] (a per-call
//! [`SignalingNetwork`] over the shared core, built from a call's
//! [`CallRouting`](super::CallRouting)) and [`MuxEndpoint`] (one leg's
//! endpoint: inbox + shared send socket).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use rfc_rules::loss::Fate;
use scenario_harness::claim::ClaimRule;
use scenario_harness::legpick::LegPicker;
use scenario_harness::SystemSides;
use sip_message::preparse::is_invite_request_buffer;
use sip_net::queue::PacketQueue;
use sip_net::stream::PeerName;
use sip_net::types::{ConnectionId, OpenAt};
use sip_net::{
    BindError, BindErrorReason, BindUdpOpts, Recipient, SendError, SendNote, SendTap,
    SignalingNetwork, UdpEndpoint, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};
use tokio::time::Instant;

use super::datagram::Datagram;
use super::late_answer::SentAnswers;
use super::late_final::SentInvites;
use super::late_request::SentRequests;
use super::loss::{DropDir, DropModel, TargetedDrop};
use super::registry::Released;
use super::registry::SocketRegistry;
use super::retransmit::CallTxns;
use super::routing::BindDecl;
use super::rtt::RttSink;
use super::tally::CallTally;
use super::taps::{CopyTap, Lane, Taps, WireTap};
use super::{
    CallGate, CallSlot, Delivery, Key, MuxCore, MuxSocket, ReceiverEntry, Role, RELEASE_HOLD,
};

/// Per-call `SignalingNetwork` over the shared [`MuxCore`].
pub struct MuxNetwork {
    pub(super) core: Arc<MuxCore>,
    /// This call instance's id — the scope of its token slot. A second call
    /// binding the same token fails explicitly (`token_collision`).
    pub(super) owner: u64,
    pub(super) token: String,
    /// The further keys the call's legs may carry in place of `token`.
    pub(super) keys: Vec<String>,
    /// The call's declared wait for its legs ([`CallRouting::pending_for`](super::CallRouting::pending_for)).
    pub(super) pending_for: Duration,
    /// Bind-order declared binds per addr (dispensed by `cursor`).
    pub(super) dispense: HashMap<SocketAddr, Vec<BindDecl>>,
    pub(super) pickers: HashMap<SocketAddr, LegPicker>,
    pub(super) cursor: Mutex<HashMap<SocketAddr, usize>>,
    /// This call's caller state, shared by its caller endpoint and its slots.
    pub(super) gate: Arc<CallGate>,
    /// How the call's binds were answered on its keys.
    pub(super) key_bind: network::KeyBind,
    /// Per-call simulated packet-loss rate applied to every endpoint bound on
    /// this network (0 = off). Each endpoint gets its own RNG seeded off
    /// `drop_seed` so alice/bob/charlie drop independently.
    pub(super) drop_rate: f64,
    /// Whether each endpoint runs the per-call SIP retransmit engine.
    pub(super) retransmit: bool,
    pub(super) drop_seed: AtomicU64,
    /// Optional deterministic targeted drop, applied per endpoint (each bound
    /// endpoint tracks its own matching-request arrivals).
    pub(super) drop_nth: Option<TargetedDrop>,
    /// The one message lost by name, on the leg it names.
    pub(super) named_loss: Option<sip_net_testkit::NamedLoss>,
    /// Duplication and late delivery on top of the loss.
    pub(super) faults: super::NetFaults,
    /// Where each bound endpoint's measured SIP round trips go; `None` = not
    /// measured.
    pub(super) rtt_sink: Option<RttSink>,
    /// The call's message tally; `None` = not tallied.
    pub(super) tally: Option<Arc<CallTally>>,
    /// The call's wire tap; `None` = not watched.
    pub(super) wire_tap: Option<WireTap>,
    /// The call's copy tap; `None` = drops are only counted.
    pub(super) copy_tap: Option<Arc<dyn CopyTap>>,
    /// The retransmit engine of every endpoint bound on this network.
    pub(super) engines: Mutex<Vec<Arc<CallTxns>>>,
    /// The parties whose bind drew an echo peer ([`NetFaults::echo_rate`](super::NetFaults)).
    pub(super) echo_parties: Mutex<Vec<String>>,
    /// Where a bind at an address the mux defines no endpoint at is made;
    /// `None`: such a bind is refused.
    pub(super) others: Option<Arc<dyn SignalingNetwork>>,
}

#[async_trait]
impl SignalingNetwork for MuxNetwork {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let Some(mux) = self.core.endpoints.get(&opts.addr) else {
            return match &self.others {
                Some(others) => others.bind_udp(opts).await,
                None => Err(BindError {
                    reason: BindErrorReason::OsError,
                    addr: opts.addr,
                    message: format!("no mux endpoint defined at {}", opts.addr),
                }),
            };
        };
        let queue = Arc::new(PacketQueue::new(mux.queue_max));
        let keyset = Arc::new(Mutex::new(Vec::new()));
        // Resolve WHAT this bind is FIRST (bind order over this addr's declared
        // binds) — the leg-scoped targeted drop below keys off the label. An
        // addr with no declared binds keeps its endpoint-role default: a caller
        // endpoint, or (callee) an undeclared-leg error.
        let decl = match self.dispense.get(&opts.addr) {
            Some(list) => {
                let mut cur = self.cursor.lock().unwrap();
                let n = cur.entry(opts.addr).or_insert(0);
                let idx = *n;
                *n += 1;
                Some(list.get(idx).cloned().ok_or_else(|| BindError {
                    reason: BindErrorReason::OsError,
                    addr: opts.addr,
                    message: format!(
                        "endpoint {} bound more times than declared (#{idx})",
                        opts.addr
                    ),
                })?)
            }
            None => None,
        };
        let uas: Option<(String, Option<ClaimRule>)> = match decl {
            Some(BindDecl::Caller) => None,
            Some(BindDecl::Uas { label, claim }) => Some((label, claim)),
            None if mux.role == Role::Callee => {
                return Err(BindError {
                    reason: BindErrorReason::OsError,
                    addr: opts.addr,
                    message: format!("callee endpoint {} bound without a declared leg", opts.addr),
                })
            }
            None => None,
        };
        // The endpoint's role follows the RESOLVED bind, not the socket: on a
        // shared-vantage socket the caller endpoint and pending UAS receivers
        // coexist on one addr.
        let role = if uas.is_some() { Role::Callee } else { Role::Caller };
        if role == Role::Caller {
            self.gate.has_caller.store(true, Ordering::Relaxed);
        }
        // One loss model + (optional) retransmit engine per endpoint, shared
        // between this endpoint (outbound) and the registry entry the inbound
        // `route` path consults, so both directions and the resend tasks agree.
        // A leg-scoped targeted drop arms only on its named leg's endpoint.
        let drop_nth = self.drop_nth.filter(|t| match t.leg {
            None => true,
            Some(leg) => uas.as_ref().map(|(l, _)| l.as_str()) == Some(leg),
        });
        let leg = uas.as_ref().map(|(label, _)| label.as_str());
        let seed = self.next_drop_seed();
        let is_faulty = !mux.endpoint.transport().is_reliable();
        let drop = Arc::new(if is_faulty {
            DropModel::new(self.drop_rate, seed, drop_nth)
                .with_faults(self.faults, !seed)
                .losing(self.named_loss.filter(|lost| lost.leg == leg).map(|lost| lost.message))
        } else {
            DropModel::new(0.0, seed, None)
        });
        let lane = Lane::new(opts.addr, opts.lane_label.as_deref(), leg);
        let taps = Taps::new(
            self.rtt_sink.clone(),
            self.tally.clone(),
            self.wire_tap.clone(),
            self.copy_tap.clone(),
            lane,
        );
        let txns = self.retransmit.then(|| {
            let echo_pace = drop.echo_pace();
            if let Some(party) = opts.lane_label.as_deref().or(leg).filter(|_| echo_pace.is_some())
            {
                self.echo_parties.lock().unwrap().push(party.to_string());
            }
            Arc::new(CallTxns::new(
                mux.endpoint.clone(),
                drop.clone(),
                mux.stats.clone(),
                taps.clone(),
                echo_pace,
            ))
        });
        if let Some(txns) = &txns {
            self.engines.lock().unwrap().push(txns.clone());
        }
        let answers = Arc::new(SentAnswers::default());
        let invites = Arc::new(SentInvites::default());

        if let Some((label, claim)) = uas {
            let claim_mode = claim.is_some();
            if claim_mode && self.pickers.contains_key(&opts.addr) {
                return Err(BindError {
                    reason: BindErrorReason::OsError,
                    addr: opts.addr,
                    message: format!(
                        "endpoint {}: declare claims OR a picker on a shared socket, not both",
                        opts.addr
                    ),
                });
            }
            let token = self.token.clone();
            let mut g = mux.reg.lock().unwrap();
            let fresh = !g.by_token.contains_key(&token);
            if fresh {
                if let Some(refused) = self.keys_refused(&g, mux, opts.addr) {
                    self.key_bind.refused.store(true, Ordering::Relaxed);
                    return Err(refused);
                }
                for key in &self.keys {
                    g.aliases.insert(key.clone(), token.clone());
                }
                self.key_bind.granted.store(true, Ordering::Relaxed);
            }
            let pending_ttl = self.core.pending_ttl;
            let slot = match g.by_token.entry(token.clone()) {
                std::collections::hash_map::Entry::Occupied(e) => {
                    let slot = e.into_mut();
                    if slot.owner != self.owner {
                        // Claims are scoped (token, rule) per call instance —
                        // a colliding token (a number shared under To-user or
                        // From-user correlation) fails HERE, before any leg
                        // could be misdelivered.
                        mux.stats.token_collision.fetch_add(1, Ordering::Relaxed);
                        self.key_bind.refused.store(true, Ordering::Relaxed);
                        return Err(BindError {
                            reason: BindErrorReason::AlreadyBound,
                            addr: opts.addr,
                            message: format!(
                                "correlation token {token:?} already registered by a \
                                 concurrent call (a number shared under To-user or \
                                 From-user correlation?)"
                            ),
                        });
                    }
                    if slot.claim_mode != claim_mode {
                        return Err(BindError {
                            reason: BindErrorReason::OsError,
                            addr: opts.addr,
                            message: format!(
                                "endpoint {}: mixed claim and non-claim receivers on one \
                                 token slot",
                                opts.addr
                            ),
                        });
                    }
                    slot
                }
                std::collections::hash_map::Entry::Vacant(v) => v.insert(CallSlot {
                    receivers: Vec::new(),
                    picker: self.pickers.get(&opts.addr).cloned(),
                    owner: self.owner,
                    claim_mode,
                    order_fired: 0,
                    arrived: false,
                    // The leg should arrive within the call's recv window; a generous
                    // multiple guards a slow SUT while still reaping a no-show.
                    // INVARIANT: this deadline (`pending_ttl * 4`) must exceed one
                    // callee `recv_timeout`, or the reaper could close a LIVE (but
                    // not-yet-`arrived`) receiver's queue out from under a pending
                    // `try_receive`. The harness sets `pending_ttl == recv_timeout`,
                    // so the 4× margin holds; keep `pending_ttl >= recv_timeout`.
                    deadline: Instant::now() + (pending_ttl * 4).max(self.pending_for),
                    gate: self.gate.clone(),
                    keys: self.keys.clone(),
                }),
            };
            let bind = self.core.bind_seq.fetch_add(1, Ordering::Relaxed);
            keyset.lock().unwrap().push(Key::Token { token, owner: self.owner, bind });
            slot.receivers.push(ReceiverEntry {
                label,
                bind,
                queue: queue.clone(),
                keyset: keyset.clone(),
                drop: drop.clone(),
                txns: txns.clone(),
                taps: taps.clone(),
                answers: answers.clone(),
                invites: invites.clone(),
                claim,
                claimed: false,
            });
        }

        // Under from-user correlation the call's key IS its caller's From
        // user, so a caller endpoint holds the key its INVITE must present.
        let caller_key =
            (role == Role::Caller && mux.correlation.is_from_user()).then(|| self.token.clone());
        Ok(Box::new(MuxEndpoint {
            local: mux.addr,
            role,
            caller_key,
            mux: mux.clone(),
            queue,
            keyset,
            gate: self.gate.clone(),
            invite_sent: AtomicBool::new(false),
            queue_max: mux.queue_max,
            drop,
            txns,
            taps,
            invites: Some(invites),
            answers,
            requests: SentRequests::default(),
            sendtap: OnceLock::new(),
            options_after_release: OnceLock::new(),
        }))
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        Vec::new()
    }
    fn transit_delay_ms(&self) -> Option<u64> {
        None
    }
    fn in_flight(&self) -> i64 {
        0
    }
    fn bump_in_flight(&self, _delta: i64) {}
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        Vec::new()
    }
    async fn await_in_flight(&self, _timeout: Duration) {}
}

impl MuxNetwork {
    /// [`MuxCore::sides`], of the multiplexer the call is on.
    pub fn sides(&self) -> Option<SystemSides> {
        self.core.sides()
    }

    /// Why the call's first receiver on a socket may not hold its keys, the
    /// token and every further key, decided under the registry lock in the
    /// step that holds them: one cooling after a failed call is held back;
    /// one a concurrent call holds is a collision, counted.
    fn keys_refused(
        &self,
        g: &SocketRegistry,
        mux: &MuxSocket,
        addr: SocketAddr,
    ) -> Option<BindError> {
        let mut keys = std::iter::once(&self.token).chain(&self.keys);
        if let Some(key) = keys.clone().find(|key| self.core.key_cooling(key)) {
            return Some(BindError {
                reason: BindErrorReason::HeldBack,
                addr,
                message: format!("correlation key {key:?} is cooling after a failed call"),
            });
        }
        let held = |key: &&String| g.aliases.contains_key(*key) || g.by_token.contains_key(*key);
        let key = keys.find(held)?;
        mux.stats.token_collision.fetch_add(1, Ordering::Relaxed);
        Some(BindError {
            reason: BindErrorReason::AlreadyBound,
            addr,
            message: format!("correlation key {key:?} already registered by a concurrent call"),
        })
    }
}

/// One call leg's endpoint: an inbox fed by the shared dispatcher + the shared
/// send socket. Deregisters on `Drop`.
struct MuxEndpoint {
    local: SocketAddr,
    role: Role,
    /// The From key a caller's initial INVITE must yield (from-user
    /// correlation only): the call's key, registered by its callee legs.
    caller_key: Option<String>,
    mux: Arc<MuxSocket>,
    queue: Arc<PacketQueue>,
    keyset: Arc<Mutex<Vec<Key>>>,
    /// The call's caller state; a caller opens it with its first INVITE.
    gate: Arc<CallGate>,
    /// This caller endpoint has sent its first INVITE.
    invite_sent: AtomicBool,
    queue_max: usize,
    /// Simulated per-call packet loss (disabled by default), shared with this
    /// call's [`CallTxns`] so retransmits are lossy too. Outbound loss is applied
    /// here in `send_to`; inbound loss is applied in the demux route path (above
    /// the retransmit engine, so a lost inbound datagram is truly gone and the
    /// peer's retransmit re-delivers it fresh).
    drop: Arc<DropModel>,
    /// Per-call SIP retransmit engine (present only when `--auto-retransmit` is on
    /// for this call). Records outbound requests/answers and drives their timers.
    txns: Option<Arc<CallTxns>>,
    /// This endpoint's taps (present iff the call has an [`RttSink`] or a
    /// [`WireTap`]), shared with the inbound `route` path.
    taps: Option<Arc<Taps>>,
    /// The INVITEs this endpoint sent, on the dialogs it opened and on the
    /// legs it took, each still owed a final or the ACK of a non-2xx one;
    /// made with the bind, handed to the registry on `Drop` so a late final
    /// is still answered (RFC 3261 §17.1.1.3).
    invites: Option<Arc<SentInvites>>,
    /// The finals this endpoint's agent sent; handed to the registry on
    /// `Drop` so a retransmitted request still draws its answer.
    answers: Arc<SentAnswers>,
    /// The non-INVITE requests this endpoint's agent sent; handed to the
    /// registry on `Drop` so a late final to one is still absorbed.
    requests: SentRequests,
    /// The recording's send tap, told of each send the loss model drops.
    sendtap: OnceLock<SendTap>,
    /// How long, once released, an in-dialog `OPTIONS` on this endpoint's
    /// dialogs still draws a `200` ([`UdpEndpoint::answer_options_after_release`]).
    options_after_release: OnceLock<Duration>,
}

impl MuxEndpoint {
    /// Every out-of-dialog request an endpoint sends (a request with no To
    /// tag) registers its Call-ID once where no endpoint of the socket holds
    /// it (`own_call_id`), so the responses and in-dialog requests of each
    /// dialog it opens demux back to it: a caller's INVITE, each later call
    /// or request it places, a request a callee endpoint originates. A
    /// caller's first INVITE opens the call's gate; under
    /// from-user correlation it must carry the call's key as its From user:
    /// a mismatch would return legs to another call (or none), so it is
    /// refused and counted, never sent. This is local bookkeeping, done even
    /// when the datagram is then dropped on the wire (a UAC that loses its
    /// INVITE still owns the dialog).
    fn register_dialog(&self, d: &Datagram<'_>) -> Result<(), SendError> {
        if d.is_response() || d.id().to_tag.is_some() {
            return Ok(());
        }
        let invite = self.role == Role::Caller
            && !self.invite_sent.load(Ordering::Relaxed)
            && is_invite_request_buffer(d.raw());
        if invite {
            if let Some(key) = &self.caller_key {
                let from = self.mux.correlation.token(d.raw());
                if from.as_deref() != Some(key.as_str()) {
                    self.mux.stats.caller_key_mismatch.fetch_add(1, Ordering::Relaxed);
                    return Err(SendError::stated(format!(
                        "caller INVITE From key {from:?} is not the call key {key:?}"
                    )));
                }
            }
        }
        if let Some(cid) = d.id().call_id {
            self.own_call_id(cid);
        }
        if invite {
            self.invite_sent.store(true, Ordering::Relaxed);
            // Release: the Call-ID registered above is visible to the
            // dispatcher that Acquire-loads the gate open.
            self.gate.invite_sent.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Demux what arrives on `cid` to this endpoint, which minted it, where no
    /// endpoint of the socket holds `cid`: a Call-ID an endpoint holds, this
    /// one or another, is left as it is. Every registration of a Call-ID an
    /// endpoint sends on goes through here. Locks the registry, then the
    /// keyset, in the order the demux and `Drop` take.
    fn own_call_id(&self, cid: &str) {
        let mut g = self.mux.reg.lock().unwrap();
        let mut keys = self.keyset.lock().unwrap();
        let mine = keys.iter().any(|k| matches!(k, Key::CallId(c) if **c == *cid));
        if !mine && !g.by_call_id.contains_key(cid) {
            let cid: Arc<str> = cid.into();
            g.by_call_id.insert(
                cid.clone(),
                Delivery {
                    caller: true,
                    queue: self.queue.clone(),
                    drop: self.drop.clone(),
                    txns: self.txns.clone(),
                    taps: self.taps.clone(),
                    invites: self.invites.clone(),
                    answers: self.answers.clone(),
                },
            );
            keys.push(Key::CallId(cid));
        }
    }
}

/// `sending`, whatever it spawns spawned on `runtime`.
async fn spawning_on<F: Future>(runtime: &tokio::runtime::Handle, sending: F) -> F::Output {
    let mut sending = std::pin::pin!(sending);
    std::future::poll_fn(|cx| {
        let _entered = runtime.enter();
        sending.as_mut().poll(cx)
    })
    .await
}

/// Hands `buf` to `endpoint` for `dst`, on the connection of `recipient` if it is stated.
pub(crate) async fn put(
    endpoint: &dyn UdpEndpoint,
    buf: &[u8],
    dst: SocketAddr,
    recipient: Option<&Recipient>,
) -> Result<(), SendError> {
    match recipient {
        Some(recipient) => endpoint.send_on(buf, dst, recipient).await,
        None => endpoint.send_to(buf, dst).await,
    }
}

impl MuxEndpoint {
    /// One datagram out, through the call's loss model and network faults. A
    /// duplicated or held-back copy leaves from a detached task, the fabric
    /// recording it when sent. A load UA's datagram is held back only where
    /// [`sip_net_testkit::holdable`] allows; the mux holds no datagram the SUT
    /// sends. The copy tap is told each send's fate as it is handed over, and
    /// a held copy's departure, and a duplicate's, when it leaves.
    async fn send(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: Option<&Recipient>,
    ) -> Result<(), SendError> {
        let d = Datagram::sniff(buf);
        let dropped = {
            self.register_dialog(&d)?;
            self.register_stray(&d);
            // Record the outbound message in the retransmit engine BEFORE the
            // loss check: a dropped request is exactly what the resender must
            // recover, and the resender re-applies the same loss model on every
            // retry.
            if let Some(txns) = &self.txns {
                txns.on_outbound(&d, dst);
            }
            if let Some(invites) = &self.invites {
                invites.on_outbound(&d, dst);
            }
            self.answers.on_outbound(&d, self.taps.as_deref());
            self.requests.on_outbound(&d);
            // A round trip runs from the first transmission attempt, lost or not.
            if let Some(taps) = &self.taps {
                taps.on_outbound(&d, dst, Instant::now());
            }
            // Simulated loss: report success (the txn believes it sent) but never
            // put the datagram on the wire — the SUT never sees it, so only
            // auto-retransmit recovers the call. The targeted OUTBOUND drop fires
            // here too (a deterministic single-shot the engine's Timer-E resend
            // then heals).
            self.drop.drops(d.id()) || self.drop.targeted_hit(d.id(), DropDir::Outbound)
        };
        if dropped {
            self.mux.stats.dropped_out.fetch_add(1, Ordering::Relaxed);
            self.sendtap.get().inspect(|tap| tap(buf, dst, SendNote::LossModel));
            self.taps.iter().for_each(|t| t.on_sent(&d, dst, Fate::Lost));
            return Ok(());
        }
        let later = |after: std::time::Duration| {
            let endpoint = self.mux.endpoint.clone();
            let taps = self.taps.clone();
            let bytes = buf.to_vec();
            let recipient = recipient.cloned();
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                taps.iter().for_each(|t| t.on_departed(&bytes, dst));
                let _ = put(endpoint.as_ref(), &bytes, dst, recipient.as_ref()).await;
            });
        };
        if let Some(after) = self.drop.copy_after(d.id()) {
            self.mux.stats.note_copy(d.id());
            later(after);
        }
        let holdable = sip_net_testkit::holdable(d.id(), false);
        if let Some(after) = self.drop.held_for(d.id(), holdable) {
            self.mux.stats.note_copy(d.id());
            self.taps.iter().for_each(|t| t.on_sent(&d, dst, Fate::Held));
            later(after);
            return Ok(());
        }
        self.taps.iter().for_each(|t| t.on_sent(&d, dst, Fate::Delivered));
        let endpoint = self.mux.endpoint.as_ref();
        let sending = put(endpoint, buf, dst, recipient);
        if endpoint.transport().is_reliable() {
            spawning_on(&self.mux.runtime, sending).await
        } else {
            sending.await
        }
    }
}

#[async_trait]
impl UdpEndpoint for MuxEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.send(buf, dst, None).await
    }

    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        self.send(buf, dst, Some(recipient)).await
    }

    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        self.mux.endpoint.reached_on(recipient, dst)
    }

    fn peer_at(&self, dst: SocketAddr) -> Option<PeerName> {
        self.mux.endpoint.peer_at(dst)
    }

    fn connection_of(&self, number: u64, peer: Option<&PeerName>) -> Option<ConnectionId> {
        self.mux.endpoint.connection_of(number, peer)
    }

    fn address_of(&self, name: &PeerName) -> Option<SocketAddr> {
        self.mux.endpoint.address_of(name)
    }

    fn is_open_to(&self, name: &PeerName, at: OpenAt) -> bool {
        self.mux.endpoint.is_open_to(name, at)
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.queue.take().await
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.queue.poll()
    }
    fn local_addr(&self) -> SocketAddr {
        self.local
    }
    fn queue_depth(&self) -> usize {
        self.queue.depth()
    }
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        sip_net::types::arrival_age(arrival_ms, &self.mux.clock)
    }
    fn queue_max(&self) -> usize {
        self.queue_max
    }
    fn counters(&self) -> UdpEndpointCounters {
        UdpEndpointCounters::default()
    }

    /// The transport of the endpoint its call shares, which its Via states.
    fn transport(&self) -> sip_message::Transport {
        self.mux.endpoint.transport()
    }

    fn install_recv_tap(&self, tap: sip_net::RecvTap) -> bool {
        self.queue.install_tap(tap);
        true
    }

    /// The tap hears the loss model's dropped sends and the engine's re-sends; the first is kept.
    fn install_send_tap(&self, tap: SendTap) -> bool {
        self.txns.iter().for_each(|txns| txns.set_sendtap(tap.clone()));
        let _ = self.sendtap.set(tap);
        true
    }

    /// The first hold asked for is kept.
    fn answer_options_after_release(&self, hold: Duration) -> bool {
        let _ = self.options_after_release.set(hold);
        true
    }
}

impl Drop for MuxEndpoint {
    fn drop(&mut self) {
        // Lock order: registry, then keyset (as the demux, which promotes a
        // leg's Call-ID into its keyset under the registry lock).
        let mut g = self.mux.reg.lock().unwrap();
        let keys: Vec<Key> = self.keyset.lock().unwrap().drain(..).collect();
        let now = Instant::now();
        let options_until = self.options_after_release.get().map(|hold| now + *hold);
        let held = |c: &str| Released {
            invite: self.invites.as_ref().and_then(|i| i.take(c)),
            answers: self.answers.take(c),
            requests: self.requests.take(c),
            options_until,
        };
        g.release_keys(keys, held, now + RELEASE_HOLD, &self.mux.stats);
        drop(g);
        self.queue.close();
        // Stop this call's resender tasks now (call ended) rather than letting them
        // run to their transaction timeout — bounded task lifetime under load.
        if let Some(txns) = &self.txns {
            txns.shutdown();
        }
    }
}

mod network;
mod stray;
#[cfg(test)]
mod tests;
