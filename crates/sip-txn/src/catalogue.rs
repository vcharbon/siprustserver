//! The transaction layer's metric families, under the `b2bua_txn_` names the
//! worker serves them by: queue and timer gauges, backlog and sweep counts,
//! the transaction-ladder rungs, the datagrams it could not parse or send.

use metric_catalogue::{label_values, Dim, Family, Labels};
use sip_message::method::Method;
use sip_retransmit::Class;

use crate::event::EventQueueClass;
use crate::metrics::CopyKind;

const EVENT_QUEUE_CLASS_VALUES: [&str; 7] =
    label_values!(EventQueueClass::ALL, EventQueueClass::label);
/// The class of an event the inbound channel dropped or deferred, indexed
/// like [`EventQueueClass::ALL`].
pub const EVENT_QUEUE_CLASS: Dim = Dim::new("reason", &EVENT_QUEUE_CLASS_VALUES);

const REQUEST_LADDER_VALUES: [&str; 4] = [
    Class::InviteClient.as_str(),
    Class::NonInviteClient.as_str(),
    Class::NonInviteProceeding.as_str(),
    Class::CancelClient.as_str(),
];

/// A transaction-ladder rung's labels: a request ladder's rows, one per
/// ladder and native method, declared; a final's or a replay's rows (with
/// `code`), and an extension method's, appear at their first rung.
const RETRANSMIT_LABELS: Labels = Labels::Union(&[
    &[Dim::new("ladder", &REQUEST_LADDER_VALUES), Dim::new("method", &Method::NATIVE_TOKENS)],
    &[Dim::new("ladder", &[]), Dim::new("method", &[]), Dim::new("code", &[])],
]);

pub const RETRANSMITS_OVERFLOW: Family = Family::counter(
    "b2bua_txn_retransmits_overflow_total",
    Labels::None,
    "rungs of b2bua_txn_retransmits_total past its cap of extension-method rows, each counted on its series whose method is _overflow",
);

pub const ACTIVE_TRANSACTIONS: Family = Family::gauge(
    "b2bua_txn_active_transactions",
    Labels::None,
    "In-flight client+server transactions.",
);

pub const TIMER_QUEUE_LEN: Family = Family::gauge(
    "b2bua_txn_timer_queue_len",
    Labels::None,
    "Live entries in the txn-layer DelayQueue (retransmit/timeout/cleanup); a climb vs flat active_transactions is a timer/slab leak.",
);

pub const RETRANSMIT_BUF_BYTES: Family = Family::gauge(
    "b2bua_txn_retransmit_buf_bytes",
    Labels::None,
    "Sum of per-txn retransmit-buffer bytes retained for retransmission.",
);

pub const SERVER_FINAL_UNSEEN_BRANCH: Family = Family::counter(
    "b2bua_txn_server_final_unseen_branch_total",
    Labels::None,
    "Non-2xx INVITE finals dropped because no server transaction held their branch (RFC 3261 section 17.2.1, one final per transaction); expected 0.",
);

pub const LATE_2XX_DROPPED: Family = Family::counter(
    "b2bua_txn_late_2xx_dropped_total",
    Labels::None,
    "2xx responses a re-INVITE client transaction absorbed, neither ACKed nor handed up, because it owes them nothing (RFC 6026 sections 7.2, 8.4): it took a non-2xx final, or it gave up at Timer B with no response. Each is a peer answering a round that already ended; it repeats the 2xx to 64*T1 and then ends the dialog with a BYE.",
);

pub const RESPONSES_OFF_HOME: Family = Family::counter(
    "b2bua_txn_responses_off_home_total",
    Labels::None,
    "Responses dropped because they arrived on another home than the one their client transaction lives on (ADR-0079 section 4): their request left from the address its top Via names, so a response arriving elsewhere matches it not (RFC 3261 section 18.1.2). Zero on a layer of one home.",
);

pub const RESPONSES_OF_ANOTHER_PEER: Family = Family::counter(
    "b2bua_txn_responses_of_another_peer_total",
    Labels::None,
    "Responses dropped because another authenticated peer sent them than the one their client transaction's request went to: a peer that learnt a branch answers for nobody else. Zero where no peer is authenticated.",
);

pub const COPIES_OFF_HOME: Family = Family::counter(
    "b2bua_txn_copies_off_home_total",
    Labels::None,
    "Copies of a request dropped because they arrived on another home than the one their server transaction lives on (ADR-0079 section 4): no replay, nothing of the copy schedule spent. Zero on a layer of one home.",
);

pub const VIA_STAMPS_UNWRITTEN: Family = Family::counter(
    "b2bua_txn_via_stamps_unwritten_total",
    Labels::None,
    "Inbound requests whose top-Via received/rport stamp (RFC 3261 section 18.2.1, RFC 3581 section 4) could not be rendered: handed on as received, their responses still sent to the stamped target; expected 0.",
);

pub const PARSE_ERRORS: Family = Family::counter(
    "b2bua_txn_parse_errors_total",
    Labels::None,
    "Inbound datagrams the SIP parser refused and the transaction layer dropped unanswered (a response, an ACK, a request no response can echo, a limit): a malformed-traffic flood or a parser regression.",
);

pub const PARSE_REFUSALS_ANSWERED: Family = Family::counter(
    "b2bua_txn_parse_refusals_answered_total",
    Labels::None,
    "Inbound requests the SIP parser refused and the transaction layer answered with a stateless 400, or a 415 for a body coding it does not decode or a session description's disposition it does not serve, or a 505 for another SIP version (RFC 3261 sections 8.2.3, 8.2.6, 21.5.6).",
);

pub const PARSE_REFUSALS_CAPPED: Family = Family::counter(
    "b2bua_txn_parse_refusals_capped_total",
    Labels::None,
    "Inbound requests the SIP parser refused that a 400, 415 or 505 could answer, dropped because the token bucket capping those answers was empty.",
);

pub const PARSE_PANICS: Family = Family::counter(
    "b2bua_txn_parse_panics_total",
    Labels::None,
    "Inbound datagrams the SIP parser panicked on and the transaction layer dropped; each one is a parser defect, expected 0.",
);

pub const TURN_PANICS: Family = Family::counter(
    "b2bua_txn_turn_panics_total",
    Labels::None,
    "Turns of the transaction layer that panicked: each costs the one transaction it was for, a new INVITE refused, a request being sent told as unanswered. Each one is a defect, expected 0; the layer ends once the turns of 32 calls in a row panic.",
);

pub const POISONED_LOCK_RECOVERIES: Family = Family::counter(
    "b2bua_txn_poisoned_lock_recoveries_total",
    Labels::Product(&[Dim::new("lock", &crate::poison::LOCKS)]),
    "Transaction-layer locks a panic poisoned, taken as they stood and cleared (process-wide), by lock; each one is a defect, expected 0.",
);

pub const SEND_ERRORS: Family = Family::counter(
    "b2bua_txn_send_errors_total",
    Labels::None,
    "Outbound datagrams the socket refused for a reason other than a full send buffer (that one is b2bua_udp_send_would_block_total): ENOBUFS, a filter's EPERM, an unreachable peer; and datagrams never sent because their send named a home the transaction layer does not serve.",
);

pub const EVENT_QUEUE_DEPTH: Family = Family::gauge(
    "b2bua_txn_event_queue_depth",
    Labels::None,
    "Inbound->app events channel current depth.",
);

pub const EVENT_QUEUE_CAPACITY: Family = Family::gauge(
    "b2bua_txn_event_queue_capacity",
    Labels::None,
    "Inbound->app events channel capacity.",
);

pub const EVENT_QUEUE_DELAY: Family = Family::gauge(
    "b2bua_txn_event_queue_delay_ms",
    Labels::None,
    "How long the oldest event waiting in the inbound->app events channel has waited, ms, read at scrape; 0 while the channel is empty.",
);

pub const KEEPALIVE_LANE_DROPS: Family = Family::counter(
    "b2bua_txn_keepalive_lane_drops_total",
    Labels::None,
    "Out-of-dialog OPTIONS the full keepalive lane dropped; the prober repeats.",
);

pub const UNATTRIBUTED_LANE_DROPS: Family = Family::counter(
    "b2bua_txn_unattributed_lane_drops_total",
    Labels::None,
    "Requests naming no call the full unattributed lane dropped before any transaction or answer; the sender retransmits.",
);

/// The way a datagram a mute dropped was going.
pub const MUTED_DIRECTION: Dim = Dim::new("direction", &["in", "out"]);

pub const MESSAGE_BUDGET_TRIPS: Family = Family::counter(
    "b2bua_txn_message_budget_trips_total",
    Labels::None,
    "Call-IDs that passed their message budget (ADR-0063 §4, B2BUA_CAP_MESSAGES_PER_CALL_ID) and were muted: a peer looping with the node past every per-path bound. Each trip logs its Call-ID.",
);

pub const MESSAGE_BUDGET_UNCOUNTED: Family = Family::counter(
    "b2bua_txn_message_budget_uncounted_total",
    Labels::None,
    "Datagrams of a new Call-ID left uncounted by the message budget because every Call-ID its full map holds is muted or has a live transaction.",
);

pub const MUTED_MESSAGES: Family = Family::counter(
    "b2bua_txn_muted_messages_total",
    Labels::Product(&[MUTED_DIRECTION]),
    "Datagrams a Call-ID's mute dropped (ADR-0063 §4), by direction: in, dropped before dispatch; out, never sent.",
);

const COPY_KIND_VALUES: [&str; 5] = label_values!(CopyKind::ALL, CopyKind::label);
/// What an absorbed copy copied, indexed like [`CopyKind::ALL`].
pub const COPY_KIND: Dim = Dim::new("kind", &COPY_KIND_VALUES);

pub const COPIES_PAST_SCHEDULE: Family = Family::counter(
    "b2bua_txn_copies_past_schedule_total",
    Labels::Product(&[COPY_KIND]),
    "A peer's copies the transaction layer absorbed past the RFC schedule (ADR-0063 §1): past the re-sends of the peer's ladder and inside T1 of the last answered copy, or later than 64·T1 after the first, by what they copied: request, cancel, non-2xx, 2xx (an orphan's), refused-invite.",
);

pub const EVENT_QUEUE_DROPS: Family = Family::counter(
    "b2bua_txn_event_queue_drops_total",
    Labels::Product(&[EVENT_QUEUE_CLASS]),
    "Ordinary events the full inbound->app channel dropped, by class, counted per wire copy (a dropped non-INVITE request is readmitted on each retransmission).",
);

pub const EVENT_QUEUE_DEFERRALS: Family = Family::counter(
    "b2bua_txn_event_queue_deferred_total",
    Labels::Product(&[EVENT_QUEUE_CLASS]),
    "Critical events the full inbound->app channel deferred for later delivery, by class; a deferral is no loss.",
);

pub const EVENT_QUEUE_DEFERRED: Family = Family::gauge(
    "b2bua_txn_event_queue_deferred",
    Labels::None,
    "Critical events waiting for room in the inbound->app channel.",
);

pub const DEFERRED_SWEPT: Family = Family::counter(
    "b2bua_txn_deferred_swept_total",
    Labels::None,
    "Deferred requests removed with the server transaction that left unanswered (at its backstop, or reaped by the sweep) before the router took them.",
);

pub const SWEEP_REAPED: Family = Family::counter(
    "b2bua_txn_sweep_reaped_total",
    Labels::None,
    "Transactions the safety-net sweep found still resident more than one sweep interval (10 s) past their lifetime deadline, and removed: each had no cleanup timer left. Expected 0.",
);

pub const UNANSWERED_FORGOTTEN: Family = Family::counter(
    "b2bua_txn_unanswered_forgotten_total",
    Labels::None,
    "Non-INVITE server transactions forgotten because the router discarded their request unrun (queue full, call cap, behind a release), so the retransmission is admitted again.",
);

pub const RELEASED_UNANSWERED_INVITES_ANSWERED: Family = Family::counter(
    "b2bua_txn_released_unanswered_invites_answered_total",
    Labels::None,
    "In-dialog INVITEs left without a final at their ended call's release, answered 481 there: a handler that died after the 100 Trying, or a re-INVITE queued behind the call's last turn (whose discard answer then finds it answered).",
);

pub const RELEASED_UNANSWERED_FORGOTTEN: Family = Family::counter(
    "b2bua_txn_released_unanswered_forgotten_total",
    Labels::None,
    "Non-INVITE server transactions with no final forgotten at their call's release (the handler died or its answer never came), so the retransmission reaches the orphan path.",
);

pub const CALL_ATTACH_REFUSED: Family = Family::counter(
    "b2bua_txn_call_attach_refused_total",
    Labels::None,
    "Server transactions the router resolved by dialog identity to a call other than the one they are attributed to: each keeps its call. Zero unless resolution and attribution disagree.",
);

pub const RETRANSMITS: Family = Family::counter(
    "b2bua_txn_retransmits_total",
    RETRANSMIT_LABELS,
    "transaction-ladder rungs the txn layer put on the wire (Timer A/E, the CANCEL sub-ladder, Timer G), by what paced them (ladder), the request's method, and the final's status on a Timer G row; the dialog-level ladders are b2bua_retransmits_total.",
)
.capped(&RETRANSMITS_OVERFLOW, &["method"]);
