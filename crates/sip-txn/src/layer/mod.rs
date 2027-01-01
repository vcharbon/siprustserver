//! The transaction layer actor.
//!
//! ## Shape (see docs/adr/0007)
//!
//! **One owner task** ("the actor") that:
//!   - owns the transaction maps, one per role (a request matches only a
//!     server transaction, a response only a client one — RFC 3261 §17.1.3,
//!     §17.2.3) — no locks, single writer;
//!   - owns one `DelayQueue` holding *every* pending SIP timer keyed by
//!     role and branch — flat memory at 50K calls instead of ~100K timer tasks;
//!   - `select!`s over (1) the external send API, (2) inbound packets it parses
//!     inline, (3) the next timer expiry, (4) the safety-net sweep.
//!
//! The send API (`send_request`/`send_response`/`send_raw`/
//! `cancel_txns_for_call`) funnels commands to the owner over an mpsc and
//! awaits a oneshot reply, so every mutation runs on the one writer — the
//! ADR-0005 single-writer seam, preserved without a per-call dispatcher (which
//! is a B2BUA-only concern; this layer is shared with the proxy).
//!
//! Module map: `handle` (public API + the command funnel) · `run` (the actor
//! loop, one pulse-stamped turn per `select!`) · `owner` (map/wheel bookkeeping) ·
//! `call_txns` (a call's transactions, as the per-call index files them) ·
//! `call_id_budget` (each Call-ID's message count and mute, ADR-0063) ·
//! `budget_gate` (every datagram in and out held to its Call-ID's budget) ·
//! `copies` (a peer's copies of a trigger answered on the RFC schedule,
//! ADR-0063 §1) · `copy_gate` (where a copy's record is read and kept) ·
//! `via_marks` (the call attribution a sent request's Via carries) ·
//! `home` (the local addresses the layer serves: each datagram tagged with
//! the one it arrived on, each send leaving from one, ADR-0079) ·
//! `ingress` (an inbound datagram parsed, a parser panic contained to it) · `client` (RFC 3261 §17.1 UAC FSM) ·
//! `client_cancel` (a client INVITE's CANCEL: held to the first provisional,
//! then its Timer-E ladder) ·
//! `client_give_up` (a client transaction's deadlines and the Timeout it reports) ·
//! `accepted` (RFC 6026 §7.2: a client INVITE after its 2xx, and who ACKs it) ·
//! `orphan` (a released call's client transactions, ADR-0034) ·
//! `commands` (the command funnel's dispatch) · `server` (§17.2 UAS FSM) ·
//! `stateless_answer` (§8.2.7: a final sent with no transaction kept) ·
//! `attach` (a server transaction attributed to the call the consumer found) ·
//! `trying` (§17.2.1: an INVITE's first provisional) · `timer_g` (§17.2.1: a
//! non-2xx final re-sent until its ACK) · `server_cancel` (§9.2: a CANCEL of a server
//! INVITE) · `shrink` (a drained table's memory returned) · `lifetime` (when a transaction leaves the map:
//! its one deadline, and the sweep over it) · `bind` (the To-tag every
//! outbound response is held to) · `seed` (ADR-0014 seeding + re-offer) ·
//! `by_peer` (the messages both ways, counted by authenticated peer) ·
//! `relinquish` (a call's transactions deleted for another node to serve) ·
//! `new_call_gate` (a consumer's switch on new calls and its queue's age, read
//! at receipt) ·
//! `events` (output-queue discipline) · `unattributed_lane` (which output a
//! request rides) · `event_receiver` (the consumer's end
//! of the event queue and the lanes) · `event_age` (the age of the
//! oldest event waiting in the queue) · `backlog` (new-call admission against
//! the deferred backlog) · `refusals` (the node's shared refusals of new
//! INVITEs) · `txn` (per-transaction state) · `unanswered` (server
//! transactions the consumer will not answer) · `unattributed` (in-dialog
//! server transactions attributed to no call) · `self_release` (the calls
//! watched for their last serving transaction's clear, ADR-0014) · `key` (a
//! server transaction's §17.2.3 identity).

mod accepted;
mod attach;
mod backlog;
mod bind;
mod bound_report;
mod budget_gate;
mod by_peer;
mod call_id_budget;
mod call_txns;
mod client;
mod client_cancel;
mod client_give_up;
mod client_key;
mod commands;
mod config;
mod copies;
mod copy_gate;
mod cut_turn;
mod event_age;
mod event_receiver;
mod events;
mod handle;
mod handled;
mod held_ack;
mod held_cancel;
mod home;
mod ingress;
mod key;
mod leave;
mod leaving;
#[cfg(test)]
mod leaving_tests;
mod lifetime;
mod new_call_gate;
mod next_hop;
mod orphan;
mod owner;
mod parse_refusal;
mod refusals;
mod reliable;
mod relinquish;
mod run;
mod seed;
mod self_release;
mod server;
mod server_cancel;
mod shrink;
mod stateless_answer;
mod stream_gate;
mod timer_g;
mod trying;
mod turn;
mod txn;
mod unanswered;
mod unattributed;
mod unattributed_lane;
mod unreached;
mod unread;
mod unrepeated;
pub(crate) mod via_marks;

pub use backlog::DeferredBound;
pub use bound_report::BoundPassed;
pub use call_id_budget::CallIdBudget;
pub use config::OnBound;
pub(crate) use event_age::EventAges;
pub use handle::{
    LaneEvents, TransactionConfig, TransactionEvents, TransactionLayer, TransactionLayerClosed,
};
pub use held_cancel::CancelledInvite;
pub use home::{Home, HomeId, HomeSendError, SpawnError};
pub use key::ServerTxnKey;
pub use new_call_gate::NewCallGate;
pub use next_hop::NextHop;
pub use orphan::OrphanOrigin;
pub use refusals::{InviteRefusals, NewCallRefusal, RefusedCopy, Verdict, REFUSED_MEMO_MAX};
pub(crate) use stream_gate::Queued;
