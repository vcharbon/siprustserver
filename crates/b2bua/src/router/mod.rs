//! `SipRouter` — consumes the transaction-layer event stream + the timer fire
//! channel, resolves each event's `callRef` (synchronously), dispatches the
//! handler body to the per-call FIFO, and commits each turn's result
//! (`commit`).
//!
//! One concern per submodule: `inbox` what the loop takes next (the keepalive
//! lane first), `resolve` keys events to calls, `intake` the panic boundary
//! around one event's way to its queue, `lost_event` what an event that
//! panicked there is owed, `ingress` is
//! the pre-dispatch pipeline, `admit` a new INVITE's router rungs of the
//! admission ladder, `discharged` the refusal of the identity of a call a
//! peer discharged, `foreign_copy` another worker's initial INVITE re-placed
//! here, `process` the per-call handler body,
//! `session_gone_gate` the drop of a relay session gone that names no live
//! call of its incarnation here, `session_silent_gate` the release of a silent
//! one no call owns,
//! `commit` the tail of a turn, `record_cap` the record-size cap its write is
//! held to, `going_away` what a message on a call going away costs the others,
//! `turn_mark` a turn's marks at the turn-point seam, `callouts` the fire-and-forget
//! async-HTTP folds, `materialise` the one path a stored replica takes to
//! become the live copy this node serves (takeover or reclaim), `departure`
//! the takeover of a departed peer's in-flight calls, `survivor_refresh` the
//! limiter refresh of a gone primary's calls, `buried_release` the limiter
//! release of the calls it removed just before it went, `undecided` the end of
//! a call materialised before its routing decision, `quiesced` the
//! self-release turn of a takeover copy, `stand_down` the turn that releases a
//! takeover copy on its primary's write, `dropped_on_delete` the turn that
//! drops a live copy of a call its backup discharged, `flush_turn` the turn a
//! replicated flush takes on its call, `reclaim`
//! the replication reclaim/discharge funnels, `bulk_reclaim` the bulk
//! reclaim's passes, a batch per turn, `readmission` the hold of those
//! reclaims while the node's own endpoint does not read ready,
//! `restore_hygiene` the replicated-timer restore seam, `release` the one
//! per-call teardown executor, `responses` the locally-authored response
//! builders, `peer_metrics` per-peer failure attribution, `turn` the
//! item offered to a call's queue, `owed` what a request whose body never
//! ran is owed, `unroutable` the answer and accounting of an event naming no
//! call, `unrestored` the messages left to the restore of their call, and
//! `takeover_window` whether a takeover may be in progress here.

mod admit;
#[cfg(test)]
mod answer_deadline_tests;
mod bulk_reclaim;
mod buried_release;
mod callout_requests;
mod callouts;
#[cfg(test)]
mod cancel_crossing_tests;
mod cancel_in_consult;
mod cannot_leave;
mod caught_up;
mod commit;
mod cut_short;
mod dead_verdict;
mod deferred_parks;
mod departure;
mod dialled_peer;
mod dialog_gate;
#[cfg(all(test, feature = "media"))]
mod discarded_turn_tests;
mod discharged;
mod dropped_on_delete;
mod ended_body;
#[cfg(test)]
mod evidence_gate_tests;
mod flush_turn;
mod foreign_copy;
#[cfg(test)]
mod foreign_copy_tests;
mod generation_missing;
mod going_away;
#[cfg(test)]
mod going_away_messages_tests;
#[cfg(test)]
mod going_away_turn_tests;
mod inbox;
mod incarnation_gate;
mod ingress;
mod initial_turn;
mod intake;
pub(crate) mod late_prack;
mod late_trying;
mod lost_event;
mod materialise;
mod notes;
mod off_wire;
mod one_owner;
mod outbox;
mod owed;
mod owed_final;
mod owed_limiter_key;
mod panicked;
#[cfg(test)]
mod panicked_events_tests;
#[cfg(test)]
mod panicked_tests;
#[cfg(test)]
mod panics_behind_the_thaw_tests;
mod peer_metrics;
mod pinned;
mod placed_seeds;
#[cfg(test)]
mod possibly_confirmed_tests;
pub(crate) use peer_metrics::outbound_proxy_target;
mod message_budget;
#[cfg(test)]
mod of_another_peer_tests;
#[cfg(test)]
mod oversize_send_tests;
mod process;
#[cfg(test)]
mod provisional_turn_tests;
mod quiesced;
mod readmission;
mod reclaim;
mod record_cap;
#[cfg(test)]
mod record_cap_tests;
mod refer_result;
mod refresh;
mod refused_request;
#[cfg(test)]
mod refused_request_tests;
mod release;
#[cfg(feature = "media")]
mod renewed_turn;
mod reply_to;
mod resend;
mod resolve;
#[cfg(test)]
mod resolve_tests;
#[cfg(test)]
mod response_facts_tests;
mod responses;
mod restore_hygiene;
#[cfg(test)]
mod retired_prack_turn_tests;
mod route_payload;
mod runaway;
mod sender;
#[cfg(feature = "media")]
mod session_gone_gate;
#[cfg(all(test, feature = "media"))]
mod session_gone_gate_tests;
#[cfg(feature = "media")]
mod session_silent_gate;
#[cfg(all(test, feature = "media"))]
mod session_silent_gate_tests;
#[cfg(test)]
mod slow_turn_tests;
mod stand_down;
mod store_fault_gate;
mod stray_cancel;
mod stuck;
#[cfg(all(test, feature = "media"))]
mod stuck_anchored_tests;
mod survivor_refresh;
pub(crate) mod takeover_window;
#[cfg(all(test, feature = "media"))]
pub(crate) mod test_relay;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod thaw_flood_tests;
mod thaw_hold;
pub(crate) mod topology_cookie;
#[cfg(test)]
mod topology_cookie_tests;
mod tripped;
mod tripped_event;
mod turn;
mod turn_label;
mod turn_mark;
pub(crate) mod txn_event;
mod undecided;
mod unheld;
mod unheld_book;
#[cfg(test)]
mod unheld_final_tests;
mod unrecoverable;
#[cfg(test)]
mod unrecoverable_tests;
mod unrestored;
mod unroutable;
mod wire;
mod wrong_home;

use bulk_reclaim::BulkReclaim;
use deferred_parks::DeferredParks;
pub(crate) use outbox::Outboxes;
use readmission::ReadmissionGate;
pub(crate) use reclaim::reap_expired_replicas;
pub(crate) use stuck::discharge_stuck;
pub(crate) use survivor_refresh::run as refresh_gone_primaries_calls;
pub(crate) use undecided::is_undecided;
// Consumed by the S7 readiness tests (`repl::s7_tests`) only.
#[cfg(test)]
pub(crate) use responses::build_options_health_response;

use std::sync::Arc;

use sip_clock::Clock;
use sip_txn::IdGen;
use tokio::sync::mpsc;

use crate::cdr::CdrWriter;
use crate::config::B2buaConfig;
use crate::dispatch::PerCallDispatcher;
use crate::limiter::LimiterWorker;
use crate::metrics::B2buaMetrics;
use crate::obligations::ObligationSet;
use crate::overload::OverloadSignal;
use crate::repl::Readiness;
use crate::rules::{RuleDefinition, ServiceDef};
use crate::store::{CallState, StoreFaults};
use crate::timers::TimerService;
use b2bua_sdk::event::CallEvent;

pub use b2bua_decision::AdaptationHttpPort;
#[doc(hidden)]
pub use commit::commit_turn;
pub use inbox::ROUTER_TICK;
#[cfg(feature = "media")]
pub use wire::Wire;
#[cfg(not(feature = "media"))]
use wire::Wire;

/// Everything a handler body and the turn commit need. Shared via `Arc`.
pub struct RouterCtx {
    pub config: B2buaConfig,
    /// This worker as a request record names the worker that relayed it: its
    /// ordinal and its identity (ADR-0055 §6).
    pub relay_owner: call::RelayOwner,
    /// The replication tunables; their defaults on an unwired node.
    pub replica: crate::node::replica::ReplicaConfig,
    pub state: CallState,
    /// Live-path store-fault probe (ADR-0023). Consulted BEFORE the sync map
    /// reads at the three live lookup sites in `process`; default = no
    /// faults (a no-op atomic read). See `store::faults` for the defined
    /// degraded-mode semantics.
    pub store_faults: StoreFaults,
    /// Wire-fault seam (`wire_faults`): read by the action executor at the one
    /// emission site it guards; default = never armed.
    pub wire_faults: crate::wire_faults::WireFaults,
    /// Turn-point seam (ADR-0055 §13): reached at a turn's sub-points;
    /// default = no probe.
    pub turn_probe: crate::turn_probe::TurnProbes,
    pub txn: Wire,
    /// The router loop's pulse: stamped per turn, and per call by a turn that
    /// works through many (the bulk reboot reclaim).
    pub router_pulse: Arc<sip_txn::LoopPulse>,
    pub timers: TimerService,
    pub(crate) dispatcher: PerCallDispatcher<turn::Turn>,
    /// Hears a call past its lifetime cap or at its overflow ceiling, as the
    /// dispatcher's offers state them.
    pub reaper: crate::reaper::Reaper,
    pub decision: Arc<crate::decision::DeadlineDecisionEngine>,
    /// The worker's one handle on its call limiter: every admit, release
    /// and refresh, none of which a call waits on beyond the admit bound.
    pub limiter: LimiterWorker,
    pub cdr: Arc<dyn CdrWriter>,
    pub id_gen: Arc<IdGen>,
    pub clock: Clock,
    /// The composed engine rule list — `flatten(services.rules) ++ core_rules()`
    /// (ADR-0016). Equal to `default_rules()` while no service is registered.
    pub rules: Arc<Vec<RuleDefinition>>,
    /// Registered callflow services (ADR-0016). Their `init` hooks run at call
    /// setup; their rules are already flattened into `rules`. Empty until a
    /// service is retrofitted.
    pub services: Arc<Vec<ServiceDef>>,
    pub metrics: B2buaMetrics,
    /// The obligation registry (ADR-0020 X7) — what every call owes at release
    /// (the CDR, the limiter release, and the relay session's release on a
    /// worker given a media relay), derived from the snapshot by
    /// `invariants::enforce` on each `→ Terminated` transition.
    pub obligations: Arc<ObligationSet>,
    /// Self-reported readiness driving the OPTIONS health responder. The
    /// unwired node uses [`Readiness::always_ready`] → always 200.
    pub readiness: Readiness,
    /// Outbound messages left unsent, by next hop (`router::cannot_leave`).
    pub unsent_waves: Arc<observe::WaveSet<crate::lifecycle::Unsent>>,
    /// The To-tag of an answer no transaction holds, derived from the request
    /// (RFC 3261 §8.2.7): the OPTIONS health answer, and the answer to an
    /// untagged request naming no call (`router::unroutable`).
    pub stateless_tagger: sip_txn::StatelessTagger,
    /// Whether a call's primary has departed (ADR-0047). `None` on an unwired
    /// node: no call there has another primary.
    pub departed: Option<crate::repl::DepartedProbe>,
    /// Whether a takeover of a peer's calls may be in progress here.
    pub takeover_window: takeover_window::TakeoverWindow,
    /// The replication streams from the peers, which confirm a proxy's dead
    /// verdict (ADR-0047 D1). `None` on an unwired node: a verdict there
    /// stands alone.
    pub(crate) peer_streams: Option<crate::repl::ReplicationSupervisor>,
    /// After a gap in this node's running, what holds the work of a call
    /// until its backup caught up (ADR-0045 item 12). `None` on an unwired
    /// node: no backup can have taken a call over.
    pub(crate) thaw: Option<crate::repl::ThawFence>,
    /// Worker-side overload signal stamped on every OPTIONS-200 reply as
    /// `X-Overload: v=1; elu=…; gc=…; adm=…`. The front proxy's ELU-band AIMD
    /// (`sip_proxy::load_observer`) consumes it; the EWMAs advance only while a
    /// sampler task drives [`OverloadSignal::sample`]. The panic-ELU and CPS
    /// bucket rungs read it; the run loop is the bucket's only taker.
    pub overload: OverloadSignal,
    /// Memory admission gate (ADR-0037): the capacity rung's ceilings and
    /// RSS sample. The overload sampler task samples it.
    pub capacity: crate::capacity::CapacityGate,
    /// The worker's refusals of new INVITEs: the one answer every admission
    /// rung sends, and the memo the brake and the transaction layer share.
    pub refusals: crate::admission::Refusals,
    /// New calls admitted at ingress and not born yet: the capacity rung
    /// counts them as calls.
    pub(crate) unborn: admit::Unborn,
    /// Re-entrant event sink: fire-and-forget work folds its result back into
    /// the router by sending a `CallEvent::InternalEvent` here, which `run`
    /// consumes via `on_event` — keeping re-entry single-threaded and out of a
    /// non-`Send` async cycle. A sender sends only a reaper verdict or one
    /// answer per request the call sent: every internal event waits past all
    /// of the call's dispatch bounds (`dispatch::class`).
    pub reentry_tx: mpsc::UnboundedSender<CallEvent>,
    /// The router's own replication commands, taken in as the pullers' are,
    /// behind the readmission gate. `None` on an unwired node: the receiver is
    /// created with this sender, so the router then has none to poll.
    pub(crate) repl_tx: Option<mpsc::UnboundedSender<ReplCommand>>,
    /// Keepalive-failure burst aggregation keyed by the failed leg's egress hop
    /// (ADR-0026): a peer going away is ONE episode — rising edge, ~5 s
    /// summaries, falling-edge totals — not one line per dead call.
    pub keepalive_waves: Arc<observe::WaveSet>,
    /// Meetings of two copies of a call, aggregated per other owner
    /// (ADR-0026): a node coming back meets every call it shares in one
    /// episode, not one line per call.
    pub meeting_waves: Arc<observe::WaveSet>,
    /// Turns that crossed a per-call cap, by cap (ADR-0057 §7).
    pub cap_trip_waves: Arc<observe::WaveSet<crate::lifecycle::CapTrip>>,
    /// The configured outbound proxy, its name looked up off the router task
    /// (per-peer failure attribution reads only its kept addresses).
    pub outbound_proxy: Option<Arc<http_net::ResolvedTarget>>,
    /// Events that resolved to no call, aggregated per class (ADR-0026).
    pub unroutable_waves: crate::lifecycle::UnroutableWaves,
    /// The PRACKs released calls still answer 200 (RFC 3262 §3).
    pub(crate) late_pracks: late_prack::LatePrackBook,
    /// The answers to finals no call here holds, by final (ADR-0063 §2).
    pub(crate) unheld_answers: unheld_book::UnheldBook,
    /// The proxies' dead verdicts this node took (ADR-0050 §3).
    pub(crate) dead_verdicts: dead_verdict::VerdictBook,
    /// How long what each proxy incarnation told is held.
    pub(crate) verdict_bounds: crate::repl::VerdictBounds,
    /// Every call's ordered outbox, released by the sync level (ADR-0055 §3).
    pub(crate) outboxes: Arc<Outboxes>,
    /// The tasks of the replica reap still ending calls (`reclaim::reap`).
    pub(crate) replica_endings: std::sync::atomic::AtomicUsize,
    /// Host-injected generic async-HTTP capability (ADR-0016 seam). `Arc`-shared
    /// into every per-call `ctx.clone()` exactly like `decision`/`limiter`;
    /// `None` → the `ServiceHttpRequest` dispatch arm folds an `outcome:"error"`
    /// re-entry instead of hitting a wire.
    pub adaptation_http: Option<Arc<AdaptationHttpPort>>,
    /// The config generations the host gave the worker, with the
    /// configurations it keeps of them ([`crate::generation_source`]);
    /// `None`: no call is pinned.
    pub(crate) generations: Option<crate::generation_source::KeptGenerations>,
    /// The embedder's sink of the rewrite point's notes (ADR-0078); `None`:
    /// they are dropped.
    pub(crate) rewrite_notes: Option<crate::node::RewriteNotes>,
    /// The media relay the host gave the worker ([`crate::anchor`]); `None`:
    /// no call is anchored.
    #[cfg(feature = "media")]
    pub(crate) anchor: Option<crate::anchor::WorkerRelay>,
}

impl RouterCtx {
    /// The per-process values a turn reads (ADR-0052 §2), under the node's
    /// own configuration.
    pub(crate) fn framework(&self) -> crate::rule_chain::Framework<'_> {
        self.framework_under(&self.config)
    }

    /// What a turn's result lands under: `config`, the configuration the
    /// turn's call reads ([`config_of`](Self::config_of)), the budgets the
    /// requests sent off a call's turn are answered by (the adaptation port's
    /// default, the limiter's admit budget, the decision deadline) and the
    /// limiter's refresh period.
    pub(crate) fn landing_under<'a>(
        &'a self,
        config: &'a crate::config::B2buaConfig,
    ) -> crate::landing::Landing<'a> {
        let admit = self.limiter.admit_budget();
        crate::landing::Landing {
            config,
            budgets: crate::answer_deadline::AnswerBudgets {
                http: self
                    .adaptation_http
                    .as_ref()
                    .map_or(std::time::Duration::ZERO, |p| p.default_timeout),
                admit,
                decision: self.config.call_control_timeout(),
                release: crate::answer_deadline::release_budget_under(&self.config, admit),
            },
            refresh_period: self.limiter.refresh_period(),
        }
    }

    /// Hand `noted` to the embedder's sink, when it gave one.
    pub(crate) fn note_rewrite(&self, noted: crate::rewrite::Noted) {
        if let Some(sink) = &self.rewrite_notes {
            sink(noted);
        }
    }

    /// Hand `answer`, this stack's own answer to `req`, received from `src`
    /// on a leg of `call`, sent with the call's record in hand outside a
    /// turn's landing pass, to the rewrite point of the configuration `call`
    /// reads, as the landing pass hands it a message, toward where the answer
    /// goes (ADR-0078); its notes to the sink.
    pub(crate) fn rewrite_answer(
        &self,
        call: &call::Call,
        req: &sip_message::SipRequest,
        src: std::net::SocketAddr,
        answer: &mut sip_message::SipResponse,
    ) {
        if self.config.outbound_rewrite.is_none() {
            return;
        }
        let Some(leg_id) = crate::rules::stated_headers::answering_leg(call, req) else { return };
        let config = self.ending_config_of(call);
        let to = sip_message::received::stamped_destination(req.top_via(), src);
        let toward = (to.ip().to_string(), to.port());
        for noted in crate::rewrite::rewrite_answer(call, &config, leg_id, answer, &toward) {
            self.note_rewrite(noted);
        }
    }

    /// [`rewrite_answer`](Self::rewrite_answer) with the record of
    /// `call_ref` resident here, read only where the node has a rewrite
    /// point; a call not resident leaves `answer` as it is.
    pub(crate) fn rewrite_resident_answer(
        &self,
        call_ref: &str,
        req: &sip_message::SipRequest,
        src: std::net::SocketAddr,
        answer: &mut sip_message::SipResponse,
    ) {
        let resident = self.config.outbound_rewrite.and_then(|_| self.state.resident(call_ref));
        if let Some(call) = resident {
            self.rewrite_answer(&call, req, src, answer);
        }
    }

    /// The owners a turn on the resident call `call_ref` reads, from its
    /// store envelope (ADR-0055 §11).
    pub(crate) fn owners(&self, call_ref: &str) -> crate::owners::Owners {
        crate::store::envelope::owners(&self.relay_owner, self.state.topology(call_ref).as_ref())
    }

    /// The owners a turn on `copy` reads, from its own envelope.
    pub(crate) fn owners_of(&self, copy: &crate::store::Enveloped) -> crate::owners::Owners {
        crate::store::envelope::owners(&self.relay_owner, copy.topology.as_ref())
    }
}

/// Replication-driven commands the puller/supervisor inject into the router loop
/// (ADR-0011 X11 / ADR-0014 fail-back). Routed through the same single-threaded
/// `run` loop as SIP events so reclaim never races the per-call handlers.
#[derive(Debug, Clone)]
pub enum ReplCommand {
    /// **Bulk reclaim** — materialise every `pri:{self}` call into the
    /// live map + re-arm timers (a rebooted primary re-*serving* its partition,
    /// not just re-storing it). Fired once the supervisor reports
    /// bootstrap-complete: the calls are parked, and armed while the node's
    /// own endpoint reads ready (`readmission`, ADR-0055 §8), each pass a
    /// batch per loop turn (`bulk_reclaim`).
    /// Keepalive timers are *smoothed* (oldest-overdue first; see
    /// `reclaim::Arming`) so a freshly-rehydrated node is not flooded by a
    /// burst of past-due OPTIONS.
    ReclaimAll,
    /// **Reactive reclaim** of one call a backup just reverse-flushed to us — the
    /// flip-race straggler an acting-backup took over *after* the bulk sweep.
    /// Asked by the router itself for a call whose announce met a write of its
    /// backup (`reclaim::announce_reclaim`): a write a bootstrap scan stored
    /// draws no other command. Held with the bulk reclaim while the node's own
    /// endpoint does not read ready.
    ReclaimCall(String),
    /// A backup's reverse flush the store did not take — the stored copy
    /// contains it or the two diverged — or one the store already read: the
    /// body is handed up to meet the live copy (`reclaim::meet_refused_flush`,
    /// ADR-0055 §7), on a turn of the call. `origin_now_ms` is the flushing
    /// node's wall clock, for timer re-anchoring. Held with the reclaim, so it
    /// meets the copy the reclaim makes live.
    ReverseFlushRefused { call_ref: String, body: Arc<[u8]>, origin_now_ms: i64 },
    /// A primary's forward flush this backup did not take: the body is handed
    /// up on the same terms as the reverse case, and meets only a live
    /// takeover copy of the call — an Element alone is kept as it is. Only the
    /// steady tail sends it: a bulk re-seed's refusals are the state of the two
    /// views, not events, and are counted alone.
    ForwardFlushRefused { call_ref: String, body: Arc<[u8]>, origin_now_ms: i64 },
    /// A primary's forward write this backup applied to the Element of a call
    /// it serves as a live takeover copy, in a scan or on the tail: handed up so
    /// the copy can stand down on it (`stand_down`, ADR-0047 D7).
    ForwardFlushApplied { call_ref: String, write: PrimaryWrite },
    /// A backup's delete of one of this node's calls, applied on the reclaim
    /// stream with the incarnation it names: the backup's takeover copy
    /// discharged the call, and a live copy of it here is dropped
    /// (`dropped_on_delete`, ADR-0047 D8).
    ReverseDeleteApplied { call_ref: String, incarnation: Option<String> },
    /// The peer of this ordinal left the membership set while its flows ran: a
    /// real stop. Its calls this node backs up with an INVITE transaction to
    /// serve are taken over at once (`departure`, ADR-0047). Sent once per stop.
    PeerDeparted(String),
    /// The Backup flow from `peer`, resumed from a position of one
    /// incarnation, heard a later one at `heard_at_ms` on the store's clock,
    /// before applying anything of it: the process it streamed from is gone,
    /// and with it the releases that process queued (`buried_release`). Sent
    /// at most once per stream.
    PeerRestarted { peer: String, heard_at_ms: i64 },
    /// The first `Noop` of a Reclaim stream from `peer`, behind every command
    /// that stream sent before it: the stream answered the catch-up `asked`
    /// of the thaw fence ([`crate::repl::ThawFence`]).
    CaughtUp { peer: String, asked: u64 },
}

/// A write of a call's primary, as a backup applied it to its Element.
#[derive(Debug, Clone)]
pub enum PrimaryWrite {
    /// The primary's body of the call.
    Put(Arc<[u8]>),
    /// The primary ended the call and deleted it; the incarnation the delete
    /// names, when it names one.
    Delete(Option<String>),
}

/// What one turn of the router took: an event, with what the transaction layer
/// states of it, or a replication command.
enum Work {
    Event(CallEvent, txn_event::Arrival),
    /// A Call-ID passed its message budget: the calls holding it end
    /// (`message_budget`).
    BudgetTripped(sip_txn::CallIdBudgetTrip),
    Repl(ReplCommand),
    /// What `readmission` held: the arming of parked calls, then the reclaim
    /// commands in arrival order.
    Released(readmission::Released),
    /// The next batch of the bulk reclaim's pass in progress, and of the
    /// writes a catch-up drew.
    BulkBatch,
    /// The thaw fence changed or a catch-up bound passed: the events it held
    /// may be free (`thaw_hold`).
    Thawed,
    /// A message whose media keys could not be sealed, dropped (ADR-0095).
    #[cfg(feature = "media")]
    Unsealable,
}

/// Run the router loop over the txn-event + timer-fire channels until both close.
/// `repl_rx` is the fail-back command receiver of a wired node; an unwired node
/// passes `None` and the loop never polls for one. Its reclaim commands wait
/// for the node's own endpoint to read ready (`readmission`), and a bulk
/// reclaim runs a batch per turn (`bulk_reclaim`). Each turn is
/// stamped on `ctx.router_pulse` from the instant it takes work until it waits
/// again. What it takes next, the keepalive lane's OPTIONS first, is
/// `inbox`'s; an OPTIONS is answered on this loop as any event, in the
/// lane's arrival order (ADR-0050 §12). Each turn tells the thaw fence how
/// long the loop stood since its last stamp, takes in first the events the
/// fence no longer holds, and holds its own event while the fence holds its
/// call (`thaw_hold`). An event whose intake panics costs that event, and
/// a run of them, each of another call, ends the loop (`intake`).
pub async fn run(
    ctx: Arc<RouterCtx>,
    txn_rx: sip_txn::TransactionEvents,
    timer_rx: mpsc::UnboundedReceiver<CallEvent>,
    reentry_rx: mpsc::UnboundedReceiver<CallEvent>,
    repl_rx: Option<mpsc::UnboundedReceiver<ReplCommand>>,
) {
    let mut readmission = ReadmissionGate::new(ctx.readiness.own_endpoint_ready());
    let mut parks = DeferredParks::default();
    let mut bulk = BulkReclaim::default();
    let pulse = ctx.router_pulse.clone();
    let mut thaw = thaw_hold::ThawHold::default();
    let mut caught_up = caught_up::CaughtUp::default();
    let mut panics = shared_loop::PanicRun::new("the router only panics: its loop ends");
    let mut inbox = inbox::Inbox::new(txn_rx, timer_rx, reentry_rx, repl_rx);
    loop {
        let work =
            match inbox.next(&ctx, &mut readmission, &thaw, bulk.due() || caught_up.due()).await {
                inbox::Taken::Keepalive(ev) => txn_event::taken(&ctx, ev),
                inbox::Taken::Work(work) => work,
                inbox::Taken::Closed => break,
            };
        let idle = pulse.age();
        pulse.turning();
        ctx.turn_probe.router_turn(&ctx.config.self_ordinal).await;
        if let Some(fence) = &ctx.thaw {
            fence.router_woke(idle.saturating_add(pulse.age()));
        }
        for _ in 0..thaw_hold::FREED_PER_TURN {
            let freed = ctx.thaw.as_ref().and_then(|fence| thaw.next_free(fence));
            let Some((ev, arrival)) = freed else { break };
            let amid = intake::Amid {
                bulk: &mut bulk,
                readmission: &mut readmission,
                parks: &mut parks,
                panics: &mut panics,
            };
            intake::take(&ctx, ev, arrival, amid, None).await;
        }
        let mut cmds = Vec::new();
        match work {
            Work::Event(ev, arrival) => {
                if let Some((call_ref, ended)) = reclaim::deferred::arming_ended_of(&ev) {
                    match ended {
                        reclaim::deferred::ArmingEnded::Ran => parks.armed(call_ref),
                        reclaim::deferred::ArmingEnded::Held => {
                            parks.held_back(call_ref);
                            readmission.held_back(call_ref);
                        }
                    }
                } else {
                    let amid = intake::Amid {
                        bulk: &mut bulk,
                        readmission: &mut readmission,
                        parks: &mut parks,
                        panics: &mut panics,
                    };
                    intake::take(&ctx, ev, arrival, amid, Some(&mut thaw)).await;
                }
            }
            Work::Thawed => {}
            #[cfg(feature = "media")]
            Work::Unsealable => {}
            Work::BudgetTripped(trip) => message_budget::end_calls_holding(&ctx, &trip),
            Work::Repl(cmd) => cmds.extend(readmission::admit(&ctx, &mut readmission, cmd)),
            Work::Released(released) => {
                if released.arm || !released.deferred.is_empty() {
                    let (deferred, then) = (released.deferred, released.cmds);
                    bulk.arm(&ctx, &mut readmission, &parks, deferred, then);
                } else {
                    cmds = released.cmds;
                }
            }
            Work::BulkBatch => {
                caught_up.step(&ctx).await;
                if bulk.due() {
                    cmds = bulk.step(&ctx, &mut readmission, &mut parks).await;
                }
            }
        }
        for cmd in cmds {
            on_repl_command(&ctx, cmd, &mut readmission, &mut bulk, &mut caught_up).await
        }
        pulse.waiting();
    }
}

/// Interpret a replication-driven [`ReplCommand`] (ADR-0011 X11 / ADR-0014);
/// a `ReclaimAll` starts the bulk reclaim's park pass in `bulk`, which holds
/// the gate `readmission` while it runs, and a `CaughtUp` what it draws in
/// `caught_up`.
async fn on_repl_command(
    ctx: &Arc<RouterCtx>,
    cmd: ReplCommand,
    readmission: &mut ReadmissionGate,
    bulk: &mut BulkReclaim,
    caught_up: &mut caught_up::CaughtUp,
) {
    match cmd {
        ReplCommand::ReclaimAll => bulk.reclaim_all(ctx, readmission),
        ReplCommand::ReclaimCall(call_ref) => flush_turn::offer_reconcile(ctx, call_ref).await,
        ReplCommand::ReverseFlushRefused { call_ref, body, origin_now_ms } => {
            let dir = reclaim::FlushDirection::Reverse;
            flush_turn::offer_refused(ctx, dir, call_ref, &body, origin_now_ms).await
        }
        ReplCommand::ForwardFlushRefused { call_ref, body, origin_now_ms } => {
            let dir = reclaim::FlushDirection::Forward;
            flush_turn::offer_refused(ctx, dir, call_ref, &body, origin_now_ms).await
        }
        ReplCommand::ForwardFlushApplied { call_ref, write } => {
            stand_down::offer(ctx, call_ref, write).await
        }
        ReplCommand::ReverseDeleteApplied { call_ref, incarnation } => {
            dropped_on_delete::offer(ctx, call_ref, incarnation).await
        }
        ReplCommand::PeerDeparted(ordinal) => departure::take_over_departed(ctx, &ordinal),
        ReplCommand::PeerRestarted { peer, heard_at_ms } => {
            buried_release::start(ctx, &peer, heard_at_ms)
        }
        ReplCommand::CaughtUp { peer, asked } => {
            if ctx.thaw.is_some() {
                caught_up.answered(peer, asked);
            }
        }
    }
}
