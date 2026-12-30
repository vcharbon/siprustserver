//! The owner task's state: transaction-map + timer-wheel bookkeeping (kept in
//! lockstep), timer dispatch, and the periodic sweep tick; its `select!` loop
//! is `run`, its inbound-packet parsing `ingress`. Protocol behavior does NOT live here — the UAC FSM is
//! `layer::client`, the UAS FSM is `layer::server`, output-queue discipline is
//! `layer::events`.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use call::TxnKind;

use sip_ids::SigningKey;
use sip_message::SipParser;
use sip_net::stream::{PeerIdentity, TrustZone};
use tokio::sync::mpsc;
use tokio_util::time::{delay_queue::Key, DelayQueue};

use crate::event::TransactionEvent;
use crate::metrics::MetricsInner;
use crate::rng::IdGen;

use super::backlog::DeferredBound;
use super::call_id_budget::{counted_as, HomeBudgets};
use super::call_txns::CallTxns;
use super::client_key::ClientMap;
use super::event_age::EventAges;
use super::handle::TransactionConfig;
use super::home::{HomeId, Homes};
use super::key::{ServerTxnId, ServerTxnIdentity, ServerTxnKey};
use super::new_call_gate::NewCallGate;
use super::parse_refusal::ParseRefusals;
use super::refusals::InviteRefusals;
use super::reliable::{Reliable, Toward};
use super::self_release::SelfReleaseWatch;
use super::shrink::{shrink_idle, SHRINK_MIN_CAPACITY};
use super::stream_gate::{OnStream, Queued, StreamGate};
use super::txn::{CancelWire, HeldAs, Timer, Transaction, TxnId, TxnRef, TxnRole};
use super::unattributed::Unattributed;

/// What a transaction leaving the map leaves of its copy records (ADR-0063
/// §1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Trace {
    /// Its copy records, retired to its Call-ID's entry.
    Records,
    /// Nothing: nothing answered its request, or its answer left as a
    /// stateless UAS sends it.
    Nothing,
}

pub(super) struct Owner {
    /// The client transactions, by the branch of the request this node sent
    /// (RFC 3261 §17.1.3: only a response matches one). Boxed so a bucket is
    /// a pointer, not the multi-KB record: the table's doubling step and its
    /// footprint after a drain scale with the live count only through 32-byte
    /// buckets, and a txn's own memory goes back to the allocator when it is
    /// deleted.
    pub(super) clients: ClientMap<Box<Transaction>>,
    /// The server transactions, by the §17.2.3 identity of the request that
    /// opened them: top-Via branch, sent-by and method ([`ServerTxnKey`],
    /// looked up by a [`ServerTxnId`] borrowed from the message). Only a
    /// request matches one. Two clients colliding on a branch hold two, and a
    /// client and a server transaction may share a branch, as when a request
    /// comes back to the node that sent it.
    pub(super) servers: HashMap<ServerTxnKey, Box<Transaction>>,
    pub(super) timers: DelayQueue<Timer>,
    pub(super) parser: Arc<dyn SipParser + Send + Sync>,
    pub(super) events_tx: mpsc::Sender<Queued>,
    /// What the events raised by connections hold of `events_tx`'s queue.
    pub(super) stream_gate: StreamGate,
    /// Which homes receive on connections.
    pub(super) reliable: Reliable,
    /// The connection the packet of this turn came on; `None` for a datagram, and
    /// out of such a turn.
    pub(super) on_stream: Option<OnStream>,
    /// The authenticated peer that sent the message of this turn; `None` where
    /// peers are not authenticated, and out of such a turn.
    pub(super) sender: Option<Arc<PeerIdentity>>,
    /// The trust zone that message came from, where nobody authenticates its sender and
    /// the host tells zones apart; `None` for a front proxy's own word.
    pub(super) zone: Option<TrustZone>,
    /// The front proxy says in what this turn reads that a request of this node reached
    /// nobody.
    pub(super) is_told_unreached: bool,
    /// The entry stamps of the events in `events_tx`'s queue.
    pub(super) event_ages: Arc<EventAges>,
    /// The keepalive lane ([`TransactionConfig::keepalive_lane`](crate::TransactionConfig)),
    /// when the layer runs one.
    pub(super) keepalive_tx: Option<mpsc::Sender<Queued>>,
    /// The unattributed lane ([`TransactionConfig::unattributed_lane`](crate::TransactionConfig)),
    /// when the layer runs one; the owner is its one sender.
    pub(super) unattributed_tx: Option<mpsc::Sender<Queued>>,
    pub(super) metrics: Arc<MetricsInner>,
    pub(super) id_gen: Arc<IdGen>,
    /// The calls the consumer asked to be told about when their **last**
    /// serving transaction clears (ADR-0014 acting-backup self-release,
    /// `layer::self_release`). On that clear we capture
    /// [`TransactionEvent::CallQuiesced`] onto the lossless critical path and drop
    /// the watch. Bounded — one entry per live takeover copy, removed when it fires.
    pub(super) self_release_watch: SelfReleaseWatch,
    /// `call_ref → its live transactions, by role`, kept in **lockstep** with
    /// `clients` and `servers` (every `set_txn`/`delete_txn` updates both; the
    /// entry is dropped when it empties). Makes the acting-backup self-release
    /// machinery — `has_txns_for`, `active_txn_count_for_call`, the
    /// last-`delete_txn` check — AND the per-call-eviction
    /// `do_cancel_txns_for_call` O(k) in the call's transactions instead of a
    /// scan of the maps. Never let this drift from the maps.
    pub(super) txn_index: HashMap<String, CallTxns>,
    /// The in-dialog server transactions attributed to no call (`layer::unattributed`).
    pub(super) unattributed: Unattributed,
    /// CRITICAL events a full events queue deferred, in FIFO order — re-offered on
    /// the [`Timer::EventRetry`] tick, never dropped while their transaction
    /// lives. These are one-shot signals whose protocol-level redelivery the
    /// layer already consumed (a deleted txn's Timeout, an answered CANCEL's
    /// Cancelled, a takeover copy's only CallQuiesced, an auto-ACKed non-2xx
    /// final, an inbound INVITE whose 100 silenced the UAC). New initial INVITEs
    /// are its only entries the consumer does not pace; `deferred_bound` caps
    /// them, and a server transaction leaving `Active` unanswered, at its
    /// backstop, takes its deferred requests with it.
    pub(super) deferred_events: VecDeque<TransactionEvent>,
    /// Critical events waiting for room on the unattributed lane, in order: at
    /// most one per INVITE transaction (`layer::unattributed_lane`).
    pub(super) deferred_unattributed: VecDeque<Queued>,
    /// [`TransactionConfig::deferred_bound`](crate::TransactionConfig).
    pub(super) deferred_bound: Option<DeferredBound>,
    /// [`TransactionConfig::invite_refusals`](crate::TransactionConfig).
    pub(super) refusals: Option<InviteRefusals>,
    /// [`TransactionConfig::new_call_gate`](crate::TransactionConfig).
    pub(super) new_call_gate: Option<NewCallGate>,
    /// Whether a [`Timer::EventRetry`] is already in the wheel (at most one).
    pub(super) event_retry_armed: bool,
    /// call_refs whose last txn cleared THIS turn but whose `CallQuiesced` must be
    /// emitted only AFTER the turn's protocol events (the ACK/Timeout that drove the
    /// delete) — else the router self-releases the takeover copy ahead of the very
    /// event it was about, orphaning it. Drained by `flush_pending_quiesce` at the
    /// end of every owner turn.
    pub(super) pending_quiesce: Vec<String>,
    /// The configured INVITE bound
    /// ([`TransactionConfig::invite_initial_timeout_ms`](crate::TransactionConfig)):
    /// the client timeout of an INVITE that has drawn a provisional and the
    /// backstop of every active INVITE transaction both derive from it.
    pub(super) invite_initial_timeout_ms: u64,
    /// The TU's first-response deadline on an initial INVITE
    /// ([`TransactionConfig::invite_first_response_timeout_ms`](crate::TransactionConfig)).
    pub(super) invite_first_response_timeout_ms: u64,
    /// [`TransactionConfig::trying_bound_ms`](crate::TransactionConfig).
    pub(super) trying_bound_ms: u64,
    /// [`TransactionConfig::consumer_arms_initial_trying`](crate::TransactionConfig).
    pub(super) consumer_arms_initial_trying: bool,
    /// [`TransactionConfig::ack_bound_ms`](crate::TransactionConfig).
    pub(super) ack_bound_ms: u64,
    /// [`TransactionConfig::cancel_bound_ms`](crate::TransactionConfig).
    pub(super) cancel_bound_ms: u64,
    /// [`TransactionConfig::consumer_ends_cancelled_reinvite`](crate::TransactionConfig).
    pub(super) consumer_ends_cancelled_reinvite: bool,
    /// [`TransactionConfig::on_bound`](crate::TransactionConfig).
    pub(super) on_bound: Option<super::config::OnBound>,
    /// [`TransactionConfig::first_hop`].
    pub(super) first_hop: Option<SocketAddr>,
    /// The INVITE server transactions holding the answers to a CANCEL, by the
    /// INVITE's Call-ID, From-tag and CSeq number and the transaction's home
    /// (`layer::held_cancel`).
    pub(super) held_cancels: HashMap<HeldAs, ServerTxnKey>,
    /// Held answers to a CANCEL whose transaction left the map this turn,
    /// sent at its end (`layer::held_cancel`), each with its Call-ID and the
    /// home it leaves from.
    pub(super) owed_sends: Vec<(String, Bytes, Toward, HomeId)>,
    /// The To-tag this node bound to a dialog it answered as UAS, by
    /// (Call-ID, From-tag) and the home of the transaction that bound it,
    /// with when, kept for Timer L past the transaction so a CANCEL or a
    /// stray answered on that home after the transaction is gone still
    /// carries it (RFC 3261 §9.2, §12.1.1). Purged on the sweep tick
    /// (`forget_expired_uas_tags`).
    pub(super) recent_uas_tags: HashMap<(String, String, HomeId), (String, tokio::time::Instant)>,
    /// [`TransactionConfig::strict_to_tag`](crate::TransactionConfig).
    pub(super) strict_to_tag: bool,
    /// [`TransactionConfig::stateless_options`](crate::TransactionConfig).
    pub(super) stateless_options: bool,
    /// [`TransactionConfig::keepalive_key`](crate::TransactionConfig).
    pub(super) keepalive_key: Option<SigningKey>,
    /// The cap and the To-tags of the answers to refused requests.
    pub(super) parse_refusals: ParseRefusals,
    /// The entry of each Call-ID: its count against
    /// [`TransactionConfig::call_id_budget`](crate::TransactionConfig) when
    /// one is set, and the copy records of its server transactions past
    /// their life (ADR-0063 §1), kept in step with `clients` and `servers`:
    /// every `set_txn` and `delete_txn` opens and closes a transaction of
    /// its Call-ID there.
    pub(super) budgets: HomeBudgets,
    /// [`TransactionConfig::traffic`](crate::TransactionConfig).
    pub(super) traffic: Arc<sip_net::Traffic>,
}

impl Owner {
    /// The owner over the event queue `events_tx` with its entry stamps, the
    /// keepalive lane `keepalive_tx` and the unattributed lane
    /// `unattributed_tx`, holding the tunables of `config` (which already
    /// sized all three).
    pub(super) fn new(
        parser: Arc<dyn SipParser + Send + Sync>,
        (events_tx, event_ages): (mpsc::Sender<Queued>, Arc<EventAges>),
        (keepalive_tx, unattributed_tx): (
            Option<mpsc::Sender<Queued>>,
            Option<mpsc::Sender<Queued>>,
        ),
        metrics: Arc<MetricsInner>,
        reliable: Reliable,
        config: TransactionConfig,
    ) -> Self {
        let judges = config.deferred_bound.is_some() || config.new_call_gate.is_some();
        let unanswerable = judges && config.invite_refusals.is_none();
        debug_assert!(!unanswerable, "a deferred bound or gate refuses through invite_refusals");
        if unanswerable {
            tracing::warn!(
                "a deferred bound or new-call gate without invite_refusals refuses nothing"
            );
        }
        Self {
            clients: ClientMap::new(),
            servers: HashMap::new(),
            timers: DelayQueue::new(),
            parser,
            events_tx,
            stream_gate: StreamGate::new(
                config.stream_event_capacity(),
                config.stream_refuse_events,
            ),
            reliable,
            on_stream: None,
            sender: None,
            zone: None,
            is_told_unreached: false,
            event_ages,
            keepalive_tx,
            unattributed_tx,
            metrics,
            parse_refusals: ParseRefusals::new(&config.id_gen),
            id_gen: config.id_gen,
            self_release_watch: SelfReleaseWatch::default(),
            txn_index: HashMap::new(),
            unattributed: Unattributed::default(),
            deferred_events: VecDeque::new(),
            deferred_unattributed: VecDeque::new(),
            deferred_bound: config.deferred_bound,
            refusals: config.invite_refusals,
            new_call_gate: config.new_call_gate,
            event_retry_armed: false,
            pending_quiesce: Vec::new(),
            invite_initial_timeout_ms: config.invite_initial_timeout_ms,
            invite_first_response_timeout_ms: config.invite_first_response_timeout_ms,
            trying_bound_ms: config.trying_bound_ms,
            consumer_arms_initial_trying: config.consumer_arms_initial_trying,
            ack_bound_ms: config.ack_bound_ms,
            cancel_bound_ms: config.cancel_bound_ms,
            consumer_ends_cancelled_reinvite: config.consumer_ends_cancelled_reinvite,
            on_bound: config.on_bound.clone(),
            first_hop: config.first_hop,
            held_cancels: HashMap::new(),
            owed_sends: Vec::new(),
            recent_uas_tags: HashMap::new(),
            strict_to_tag: config.strict_to_tag,
            stateless_options: config.stateless_options,
            keepalive_key: config.keepalive_key.clone(),
            budgets: HomeBudgets::new(config.call_id_budget),
            traffic: config.traffic,
        }
    }

    // ── map bookkeeping (keeps the active-txn gauge == map sizes) ───────────

    /// The transaction `id` names.
    pub(super) fn txn(&self, id: TxnRef<'_>) -> Option<&Transaction> {
        match id {
            TxnRef::Client(branch) => self.clients.get(branch),
            TxnRef::Server(id) => self.servers.get(&id as &dyn ServerTxnIdentity),
        }
        .map(|t| &**t)
    }

    /// [`txn`](Self::txn), mutable.
    pub(super) fn txn_mut(&mut self, id: TxnRef<'_>) -> Option<&mut Transaction> {
        match id {
            TxnRef::Client(branch) => self.clients.get_mut(branch),
            TxnRef::Server(id) => self.servers.get_mut(&id as &dyn ServerTxnIdentity),
        }
        .map(|t| &mut **t)
    }

    /// The server transaction a message naming `id` belongs to (§17.2.3).
    pub(super) fn server(&self, id: ServerTxnId<'_>) -> Option<&Transaction> {
        self.txn(TxnRef::Server(id))
    }

    /// The server transaction a CANCEL or an ACK naming `id` that arrived on
    /// `home` changes: one of that home alone (ADR-0079 §4).
    pub(super) fn server_on(&self, id: ServerTxnId<'_>, home: HomeId) -> Option<&Transaction> {
        self.server(id).filter(|t| t.home == home)
    }

    /// [`server`](Self::server), mutable.
    pub(super) fn server_mut(&mut self, id: ServerTxnId<'_>) -> Option<&mut Transaction> {
        self.txn_mut(TxnRef::Server(id))
    }

    pub(super) fn set_txn(&mut self, txn: Transaction) {
        let new_call_ref = txn.call_ref.clone();
        let id = txn.id.clone();
        let now = tokio::time::Instant::now();
        let budgets = self.budgets.of(txn.home);
        let under = counted_as(&txn.call_id, txn.counted_with());
        budgets.opened(&under, txn.call_ref.as_deref(), txn.caller_tag(), now);
        // A re-insert of the same identity (a client send reusing a live
        // branch) must not double-count: drop the displaced txn's contribution
        // before adding the new one.
        let displaced = match &id {
            TxnId::Client(branch) => self.clients.insert(branch.clone(), Box::new(txn)),
            TxnId::Server(key) => self.servers.insert(key.clone(), Box::new(txn)),
        };
        if let Some(old) = displaced {
            // A request matching a server transaction is absorbed by it, and a
            // seed skips an occupied identity: only a client is displaced.
            debug_assert!(old.role() == TxnRole::Client, "a server transaction was displaced");
            self.budgets.of(old.home).closed(&counted_as(&old.call_id, old.counted_with()));
            // The displaced txn's queue entries are keyed by the SAME identity
            // the replacement now owns; left in the wheel they would fire
            // against the new txn (spurious retransmit/timeout/cleanup) and their
            // Keys would alias once their slots are reused. Physically remove them
            // now — cancel and queue membership move together (CLAUDE.md).
            self.cancel_timer(old.retransmit_key);
            self.cancel_timer(old.timeout_key);
            self.cancel_timer(old.cleanup_key);
            self.cancel_timer(old.cancel_retransmit_key);
            self.untrack_call_ref(&old.call_ref, id.as_ref());
            // The displaced txn's held CANCEL dies with it — a never-sent one
            // is counted dropped so the held counters reconcile
            // (held == flushed + dropped).
            if old.held_cancel.is_some_and(|h| h.wire == CancelWire::Held) {
                self.metrics
                    .held_cancels_dropped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        self.track_call_ref(&new_call_ref, &id);
        self.sync_active();
    }

    /// Add `id` to `call_ref`'s live transactions, in lockstep with a map
    /// insert. A txn with no `call_ref` (out-of-dialog initial INVITE /
    /// OPTIONS) is not indexed.
    pub(super) fn track_call_ref(&mut self, call_ref: &Option<String>, id: &TxnId) {
        let Some(cr) = call_ref else { return };
        let txns = self.txn_index.entry(cr.clone()).or_default();
        match id {
            TxnId::Client(branch) => txns.client.insert(branch.clone()),
            TxnId::Server(key) => txns.server.insert(key.clone()),
        };
    }

    /// Remove `id` from `call_ref`'s live transactions, in lockstep with a
    /// map remove; the entry is dropped when it empties so `has_txns_for` is a
    /// plain `contains_key`.
    pub(super) fn untrack_call_ref(&mut self, call_ref: &Option<String>, id: TxnRef<'_>) {
        let Some(cr) = call_ref else { return };
        let Some(txns) = self.txn_index.get_mut(cr) else { return };
        match id {
            TxnRef::Client(branch) => txns.client.remove(branch) | txns.settled.remove(branch),
            TxnRef::Server(id) => txns.server.remove(&id as &dyn ServerTxnIdentity),
        };
        if txns.holds_none() {
            self.txn_index.remove(cr);
        }
    }

    /// Take the txn `id` names off its call's books while it stays
    /// resident: `has_txns_for` / `ActiveTxnCount` no longer see it, and a
    /// watched call it was the last transaction of hears `CallQuiesced` at end
    /// of turn (ADR-0014), exactly as if the txn had been deleted.
    pub(super) fn detach_from_call(&mut self, id: TxnRef<'_>) {
        let Some(cr) = self.txn_mut(id).and_then(|t| t.call_ref.take()) else {
            return;
        };
        self.untrack_call_ref(&Some(cr.clone()), id);
        self.quiesce_if_last(cr);
    }

    /// Take the client txn at `branch`, an INVITE Accepted after a 2xx or a
    /// non-INVITE Completed on its final, off its call's books while the call
    /// keeps it: `has_txns_for` / `ActiveTxnCount` no longer see it, as
    /// [`detach_from_call`](Self::detach_from_call), but
    /// `cancel_txns_for_call` and `relinquish_call` still reach it.
    pub(super) fn settle(&mut self, branch: &str) {
        let Some(cr) = self.clients.get(branch).and_then(|t| t.call_ref.clone()) else {
            return;
        };
        let Some(txns) = self.txn_index.get_mut(&cr) else { return };
        if txns.client.remove(branch) {
            txns.settled.insert(branch.to_string());
            self.quiesce_if_last(cr);
        }
    }

    /// Delete the transaction `id` names, its timers with it, leaving its
    /// copy records (ADR-0063 §1) and, for a server INVITE transaction, the
    /// To-tag it bound (Timer L), where no later final's is remembered. No
    /// other request's is. Whether it was there.
    pub(super) fn delete_txn(&mut self, id: TxnRef<'_>) -> bool {
        self.remove_txn(id, Trace::Records)
    }

    /// Delete the server transaction `id` names, its timers with it, leaving
    /// nothing behind: no copy record, nothing on the unattributed books, and
    /// no remembered To-tag, as one that sent nothing bound none. Its request
    /// went unanswered or was answered statelessly (RFC 3261 §8.2.7), so a
    /// copy of it is a first arrival. Whether it was there.
    pub(super) fn forsake_server(&mut self, id: ServerTxnId<'_>) -> bool {
        self.remove_txn(TxnRef::Server(id), Trace::Nothing)
    }

    fn remove_txn(&mut self, id: TxnRef<'_>, trace: Trace) -> bool {
        let removed = match id {
            TxnRef::Client(branch) => self.clients.remove(branch),
            TxnRef::Server(id) => self.servers.remove(&id as &dyn ServerTxnIdentity),
        };
        match removed {
            Some(mut t) => {
                if trace == Trace::Records {
                    self.retire_copies(&mut t);
                }
                self.budgets.of(t.home).closed(&counted_as(&t.call_id, t.counted_with()));
                if t.role() == TxnRole::Server && t.kind == TxnKind::Invite {
                    if let Some(tag) = t.bound_to_tag() {
                        self.keep_uas_tag((&t.call_id, &t.from_tag), tag, t.home);
                    }
                }
                if let Some(held) = t.unsent_cancel.take() {
                    self.owe_held_cancel(*held, t.home);
                }
                self.cancel_timer(t.retransmit_key);
                self.cancel_timer(t.timeout_key);
                self.cancel_timer(t.cleanup_key);
                self.cancel_timer(t.cancel_retransmit_key);
                self.untrack_call_ref(&t.call_ref, id);
                if self.unattributed.left(&t.call_id, id) {
                    self.unattributed_settled(&t.call_id);
                }
                if let (Some(refusals), Some(held)) = (&self.refusals, t.held.take()) {
                    refusals.release(held);
                }
                self.sync_active();
                if t.orphaned {
                    self.metrics
                        .orphaned_transactions
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
                // A txn leaving with a never-sent CANCEL — the crossing-2xx
                // final (cancellation moot), an INVITE whose branch drew no
                // provisional to the end of its hold (§9.1), the sweep — is
                // counted dropped here.
                if t.held_cancel.as_ref().is_some_and(|h| h.wire == CancelWire::Held) {
                    self.metrics
                        .held_cancels_dropped
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                // ADR-0014 self-release: if this was the LAST transaction for a
                // watched call, the consumer must hear CallQuiesced so it can shed
                // its acting-backup takeover copy — but only AFTER this turn's
                // protocol event (the ACK/Timeout that drove the delete), so defer
                // it to `flush_pending_quiesce`. (For a 2xx INVITE the server txn
                // lingers in `Accepted` until Timer L — the ACK of a 2xx takes a
                // new branch and matches no transaction — so this fires at Timer
                // L, after the ACK relay. An INVITE server txn detached on an ACK
                // it matched, `call_ref` already `None`, was accounted then, as
                // was a client txn settled Accepted on its 2xx.)
                if let Some(cr) = t.call_ref {
                    self.quiesce_if_last(cr);
                }
                true
            }
            None => false,
        }
    }

    /// Arm `timer` after `delay`, held within the wheel's range.
    pub(super) fn arm(&mut self, timer: Timer, delay: Duration) -> Key {
        sip_clock::delay_queue::insert(&mut self.timers, timer, delay)
    }

    pub(super) fn cancel_timer(&mut self, key: Option<Key>) {
        if let Some(k) = key {
            self.timers.try_remove(&k);
        }
    }

    fn sync_active(&self) {
        self.metrics
            .active_transactions
            .store(self.clients.len() + self.servers.len(), std::sync::atomic::Ordering::Relaxed);
    }

    /// Any transaction (any role/state) still on `call_ref`'s books? O(1) via
    /// the lockstep `txn_index`; a settled client txn is not on them.
    pub(super) fn has_txns_for(&self, call_ref: &str) -> bool {
        self.txn_index.get(call_ref).is_some_and(|t| t.on_books() > 0)
    }

    // ── timer firing ─────────────────────────────────────────────────────────

    pub(super) async fn fire_timer(&mut self, homes: &Homes, timer: Timer) {
        // A fired entry has already left the `DelayQueue` (`poll_expired` freed its
        // slab slot), so the `Key` we still hold for it is now STALE — the next
        // `insert` reuses that exact slot and yields the SAME `Key`. Null the field
        // BEFORE any further work, so a later `cancel_timer`/`delete_txn` can never
        // `try_remove` a reused slot and evict an unrelated live timer (the
        // CLAUDE.md no-generation aliasing hazard). `fire_retransmit` re-sets the
        // retransmit `Key` if it reschedules; the no-reschedule path leaves None.
        match timer {
            Timer::ClientRetransmit(branch) => {
                if let Some(t) = self.clients.get_mut(&branch) {
                    t.retransmit_key = None;
                }
                self.fire_retransmit(homes, &branch).await
            }
            Timer::ServerRetransmit(key) => {
                if let Some(t) = self.server_mut(key.id()) {
                    t.retransmit_key = None;
                }
                self.fire_server_retransmit(homes, key.id()).await
            }
            Timer::ClientTimeout(branch) => {
                if let Some(t) = self.clients.get_mut(&branch) {
                    t.timeout_key = None;
                }
                self.fire_timeout(&branch)
            }
            Timer::FirstResponse(branch) => self.fire_first_response(&branch),
            Timer::Trying(key, opened) => self.fire_trying(homes, &key, opened).await,
            Timer::CallOver(key, opened) => self.fire_call_over(homes, &key, opened).await,
            Timer::AckBound(branch, opened) => self.fire_ack_bound(homes, &branch, opened).await,
            Timer::CancelBound(key, opened) => self.fire_cancel_bound(homes, &key, opened).await,
            Timer::Cleanup(id) => {
                if let Some(t) = self.txn_mut(id.as_ref()) {
                    t.cleanup_key = None;
                }
                self.expire(id.as_ref());
            }
            Timer::CancelRetransmit(branch) => {
                if let Some(t) = self.clients.get_mut(&branch) {
                    t.cancel_retransmit_key = None;
                }
                self.fire_cancel_retransmit(homes, &branch).await;
            }
            Timer::EventRetry => {
                self.event_retry_armed = false;
                self.flush_deferred();
            }
        }
    }

    /// The periodic housekeeping pass: the lifetime safety net, the Timer L
    /// memo purge, the lapsed Call-ID counts, and the idle-table shrink and
    /// buffer census.
    pub(super) fn sweep(&mut self) {
        self.reap_overdue();
        self.forget_expired_uas_tags();
        self.budgets.expire(tokio::time::Instant::now());
        self.clients.shrink_idle();
        shrink_idle(&mut self.servers);
        shrink_idle(&mut self.txn_index);
        self.unattributed.shrink_idle();
        // `shrink_to_fit` only trims the slab's free tail and never moves an
        // entry, so every `Key` stored on a txn stays valid (`compact` would not).
        let cap = self.timers.capacity();
        if cap > SHRINK_MIN_CAPACITY && self.timers.len() < cap / 4 {
            self.timers.shrink_to_fit();
        }
        // Census the retained retransmit-buffer bytes (same periodic pass) so a
        // buffer-retention leak is visible vs flat txns: the request images
        // and the ACKs an Accepted client txn keeps for its 2xx repeats.
        let buf_bytes: u64 = self
            .clients
            .values()
            .chain(self.servers.values())
            .map(|t| {
                let acks = t.dialogs.iter().filter_map(|d| d.ack.as_ref().map(|(ack, _)| ack));
                t.retransmit_buf.iter().chain(acks).map(|b| b.len() as u64).sum::<u64>()
            })
            .sum();
        self.metrics.retransmit_buf_bytes.store(buf_bytes, std::sync::atomic::Ordering::Relaxed);
    }
}
