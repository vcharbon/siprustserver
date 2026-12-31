//! `call` — the CallContext data model.
//!
//! A pure, synchronous leaf crate: the [`Call`]→[`model::Leg`]→[`model::Dialog`]
//! data model ([`model`]), its lens/accessor/timer helpers ([`helpers`]),
//! `callRef` derivation ([`callref`]), the call [`incarnation`] grammar, the
//! SIP routing index grammar ([`index_key`]), decision-engine feature
//! activations ([`features`]), the header statements a decision makes
//! ([`header_update`]), the transaction kinds a TU names ([`txn`]), and the
//! pluggable body [`codec`].
//!
//! ## What this crate is NOT (deferred — see ADR-0008)
//!
//! - **`CallState`** — the stateful, per-call-serialized owner of the in-memory
//!   call map + persistence + orphan sweep; it lives with the
//!   b2bua runtime, not in this leaf.
//! - **`TimerService`** — live timer scheduling. The data model carries only
//!   *serializable* [`model::TimerEntry`] intents; firing rides `sip-txn`'s
//!   `DelayQueue` driver, not a new wheel.
//! - **SIP parsing.** SIP payloads are carried as raw bytes; header/message
//!   extraction lives in `sip-message` only.

// The panic set and the overflow lint at deny outside test code (ADR-0051 §2, §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::iter_over_hash_type,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

pub mod callref;
pub mod codec;
pub mod features;
pub mod header_update;
pub mod helpers;
pub mod incarnation;
pub mod index_key;
pub mod message_kind;
pub mod model;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod txn;

// callRef derivation + parsing (a-leg identity → replicated key).
pub use callref::{
    call_ref_primary, derive_call_ref, derive_call_ref_of, parse_call_ref, ParsedCallRef,
};
// Which of the successive calls on one callRef: `{call_ref}#{mark}`.
pub use incarnation::{derive_incarnation, incarnation_mark};
// The SIP routing index: a call's keys and the lookups that read them.
pub use index_key::{
    call_index_keys, index_keys_len_within, IndexHit, IndexLookup, KeyKind, Probe,
};
// The transaction kinds and timeouts a transaction user names.
pub use txn::{TxnKind, TxnTimeoutKind};
// Pluggable body codec (msgpack default).
pub use codec::{CallBodyCodec, CallDecodeError, CallEncodeError, MsgpackCodec};
// The Call→Leg→Dialog tree + call-level satellites.
pub use model::{
    ALegInviteSnapshot, ActivePeer, ActiveRule, Call, CallModelState, Leg, PolicyUpdateBody,
    SipHeader,
};
// The reliable provisionals a call received (RFC 3262) and the answers its
// dialogs owe (RFC 3264).
pub use model::{
    CSeq, Ceased, Ladder, OwedAnswer, Provisional, ProvisionalId, RSeq, ResponderAck, Shown,
};
// The call's admission state on the call limiter (ADR-0040).
pub use model::{
    AdmitOutcome, AdmitReport, CallLimiterState, ConsultAdmits, LimiterEntry, LimiterHeld,
    RefreshApplied, Replacement, CHANGE_EPOCH,
};
// Leg + dialog state.
pub use model::{
    ByeDisposition, Dialog, DialogEnd, DialogId, DialogSdpSession, DialogState, Dialogs, Direction,
    EarlierAck, EndingBy, HostPort, InviteExchange, LegDisposition, LegKind, LegPeer, LegSdpFacts,
    LegSpace, LegState, OutboundInvite, OwnedSent, PeerDescribed, PeerDialog, PendingTarget,
    ReAckedCopy, RelayOwner, RemoteInfo, Ring, SentDescription, StatedVersions, StreamLayout,
    Unacked2xx, EARLIER_ACKS_PER_CALL, EARLIER_ACKS_PER_DIALOG, PENDING_TARGETS_PER_DIALOG,
};
// The request records a call's dialogs hold (ADR-0055 §2).
pub use model::{
    DialogUsage, RequestOrigin, RequestRecord, SentRequest, KEEPALIVE_AUTHOR,
    SESSION_REFRESH_AUTHOR,
};
// The retained emission every dialog-level retransmission repeats (ADR-0032 X3)
// and the obligation that discharges its ladder (X4).
pub use model::{AnsweredRequest, Obligation, OffTurnRequest, Repeat, Repeated, RetainedEmission};
// The subscriptions this stack notifies or holds on a dialog (RFC 6665) and
// its requests waiting there.
pub use model::{
    Behind, NotifyInFlight, Queued, QueuedRequest, Subscribed, Subscription, SubscriptionState,
};
// Timers, CDR events, the message ring, the decision log and the termination
// record on the replicated body.
pub use model::{millis_i64, millis_u64, Deadline};
// Who sent the INVITE, where peers are authenticated.
pub use model::{
    AskedSessionTimer, LegSessionTimer, RefreshedBy, RunningSessionTimer, ASKED_TIMERS_PER_LEG,
};
pub use model::{AuthenticatedPeer, CertificateFacts};
// The routing answers a call dials (attempts).
pub use model::{Attempt, AttemptCause, AttemptId, AttemptOutcome};
pub use model::{
    CdrEvent, CdrEventType, DecisionKind, DecisionMark, EntryHeader, MessageDirection,
    MessageEntry, MessageRing, Snoozed, Termination, TerminationCause, TimeoutKind, TimerEntry,
    TimerKey, TimerScope, TimerScopeKind, TimerType,
};
// Per-service slices + state-machine identifiers (ADR-0016).
pub use model::{
    ExtMap, MachineId, PendingResync, PromotePemState, RelayFirst18xState, ReleaseEventKind,
    ReroutePhase, RerouteState, StateLabel, TransferPhase, TransferState,
};
