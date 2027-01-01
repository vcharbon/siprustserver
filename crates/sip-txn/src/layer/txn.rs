//! Per-transaction state: the [`Transaction`] record, its role/state enums
//! and the [`Timer`] wheel entries. The FSM transitions do NOT live here —
//! client (§17.1) side is `layer::client`, server (§17.2) side is
//! `layer::server`; when a transaction leaves the map is `layer::lifetime`.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use sip_message::{Method, SipHeader, SipRequest};
use tokio_util::time::delay_queue::Key;

use call::{TxnKind, TxnTimeoutKind};
use sip_net::stream::{PeerName, TrustZone};
use sip_net::PeerAt;
use sip_retransmit::Ladder;

use super::call_id_budget::Whom;
use super::copies::{Copies, FinalCopies};
use super::home::HomeId;
use super::key::{ServerTxnId, ServerTxnKey};
use super::lifetime::Lifetime;
use super::next_hop::NextHop;
use super::refusals::HeldInvite;
use super::reliable::{Back, Toward};
use crate::seed::SeededBye;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TxnRole {
    Client,
    Server,
}

/// Transaction lifecycle. There is no `Terminated` state: the hold that
/// follows a final (Timer D/H/J/K/L/M, or Timer I after the ACK) ends by
/// deleting the transaction from the map ([`Lifetime`]). A resident txn that
/// has sent or received its final is `Completed`, `Confirmed` or `Accepted`;
/// each refuses a second final.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TxnState {
    Trying,
    Proceeding,
    /// A final sent or received; held for Timer D/H/J/K. A non-INVITE client
    /// txn here absorbs every response (RFC 3261 §17.1.2.2). An INVITE client txn
    /// here took a non-2xx: it re-ACKs each copy of that final and absorbs
    /// every 1xx (RFC 3261 §17.1.1.2); a re-INVITE's absorbs a later 2xx (RFC
    /// 6026 §8.4), a dialling INVITE's hands it up.
    Completed,
    /// INVITE server txn whose non-2xx final is ACKed (RFC 3261 §17.2.1):
    /// held for Timer I, absorbing ACK retransmissions and any further final
    /// the TU offers on the branch. Nothing retransmits or times out here.
    Confirmed,
    /// RFC 6026 Accepted, after a 2xx; nothing retransmits or times out here.
    /// An INVITE server txn that sent a 2xx (§7.1, §8.7): held for Timer L,
    /// passing every ACK up and absorbing every copy of its INVITE, but the
    /// first copy an Accepted seed meets before its 2xx left (`replay_cached`).
    /// An INVITE client txn that took a 2xx (§7.2): held for Timer M from
    /// that 2xx, absorbing every 1xx and non-2xx (§8.4). While its call holds
    /// it, every later 2xx reaches the TU, which owns each ACK (RFC 3261
    /// §13.2.2.4); once orphaned, the layer sends each dialog's ACK itself
    /// (`layer::orphan`).
    Accepted,
}

impl TxnState {
    /// No final yet: Timer B/F and retransmits act only here, and a client
    /// INVITE that gave up stays here, held, with both stopped.
    pub(super) fn is_active(self) -> bool {
        matches!(self, TxnState::Trying | TxnState::Proceeding)
    }
}

/// A transaction's identity, owned: a client transaction's branch, a server
/// transaction's [`ServerTxnKey`] (RFC 3261 §17.1.3, §17.2.3).
#[derive(Debug, Clone)]
pub(super) enum TxnId {
    Client(String),
    Server(ServerTxnKey),
}

impl TxnId {
    pub(super) fn as_ref(&self) -> TxnRef<'_> {
        match self {
            TxnId::Client(branch) => TxnRef::Client(branch),
            TxnId::Server(key) => TxnRef::Server(key.id()),
        }
    }
}

/// A transaction's identity, borrowed — from a message, a timer or the
/// transaction itself.
#[derive(Debug, Clone, Copy)]
pub(super) enum TxnRef<'a> {
    Client(&'a str),
    Server(ServerTxnId<'a>),
}

impl TxnRef<'_> {
    pub(super) fn role(self) -> TxnRole {
        match self {
            TxnRef::Client(_) => TxnRole::Client,
            TxnRef::Server(_) => TxnRole::Server,
        }
    }

    pub(super) fn to_id(self) -> TxnId {
        match self {
            TxnRef::Client(branch) => TxnId::Client(branch.to_string()),
            TxnRef::Server(id) => TxnId::Server(id.to_key()),
        }
    }
}

/// Which DelayQueue entry a fired timer corresponds to: the transaction it
/// belongs to, a client one by its branch, a server one by its key.
#[derive(Debug, Clone)]
pub(super) enum Timer {
    /// Timer A (INVITE) / Timer E (non-INVITE) — client retransmit.
    ClientRetransmit(String),
    /// Timer G (RFC 3261 §17.2.1) — INVITE *server* txn retransmit of an unACKed
    /// non-2xx final. Disjoint from `ClientRetransmit` (a txn is client XOR server),
    /// so both reuse the `retransmit_*` fields without colliding.
    ServerRetransmit(ServerTxnKey),
    /// Timer B (INVITE) / Timer F (non-INVITE) — client transaction timeout.
    ClientTimeout(String),
    /// The TU's first-response deadline on an initial INVITE (ADR-0044): fired
    /// with the branch still unanswered, it reports the hop dead; the
    /// transaction runs on to Timer B. Its key is never stored — the fire
    /// reads the transaction's state and is a no-op on anything else.
    FirstResponse(String),
    /// The §17.2.1 bound of the server INVITE transaction opened at the
    /// instant it carries: its 100 leaves then if nothing has (`layer::trying`).
    /// Its key is never stored; the fire reads the transaction's state.
    Trying(ServerTxnKey, tokio::time::Instant),
    /// The transaction's end of life, due at its [`Lifetime`] deadline — the
    /// backstop of an active one, the end of a hold otherwise. Every resident
    /// transaction has exactly one; firing removes the transaction.
    Cleanup(TxnId),
    /// The bound of the client INVITE transaction opened at the instant it
    /// carries on the ACK of its non-2xx final (`layer::held_ack`): the ACK
    /// leaves then if its consumer released none. Its key is never stored;
    /// the fire reads the transaction.
    AckBound(String, tokio::time::Instant),
    /// The bound of the server non-INVITE transaction opened at the instant it
    /// carries on its answer once its call was released
    /// (`layer::unrepeated`): its request is refused then if nothing answered
    /// it. Its key is never stored; the fire reads the transaction.
    CallOver(ServerTxnKey, tokio::time::Instant),
    /// The bound of the server INVITE transaction opened at the instant it
    /// carries on the answers to a CANCEL of it (`layer::held_cancel`): the
    /// 200 and the 487 leave then if its consumer released none. Its key is
    /// never stored; the fire reads the transaction.
    CancelBound(ServerTxnKey, tokio::time::Instant),
    /// Timer E for the on-wire CANCEL (RFC 3261 §17.1.2.2 — a CANCEL is a
    /// non-INVITE request, but it reuses its INVITE's branch and builds no txn
    /// of its own, so its retransmit ladder rides the INVITE client txn as the
    /// [`HeldCancel`] sub-state). Paced T1 → doubling → capped at T2, stopped
    /// at the 64·T1 ceiling.
    CancelRetransmit(String),
    /// Re-offer CRITICAL events (Timeout / Cancelled / CallQuiesced / a consumed
    /// non-2xx final / an inbound INVITE whose 100 silenced the UAC) that a full
    /// events queue deferred — never dropped. At most ONE in flight
    /// (`event_retry_armed`); its `Key` is never stored, so the CLAUDE.md
    /// stale-`Key` aliasing hazard cannot arise.
    EventRetry,
}

impl Timer {
    /// The transaction it is of, none for the backlog's.
    pub(super) fn of(&self) -> Option<TxnRef<'_>> {
        match self {
            Timer::ClientRetransmit(branch)
            | Timer::ClientTimeout(branch)
            | Timer::FirstResponse(branch)
            | Timer::AckBound(branch, _)
            | Timer::CancelRetransmit(branch) => Some(TxnRef::Client(branch)),
            Timer::ServerRetransmit(key)
            | Timer::Trying(key, _)
            | Timer::CallOver(key, _)
            | Timer::CancelBound(key, _) => Some(TxnRef::Server(key.id())),
            Timer::Cleanup(id) => Some(id.as_ref()),
            Timer::EventRetry => None,
        }
    }
}

/// Wire status of the CANCEL datagram parked on its INVITE client txn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CancelWire {
    /// Never sent — waiting on the branch's first provisional (RFC 3261
    /// §9.1).
    Held,
    /// On the wire; only the [`Timer::CancelRetransmit`] ladder re-sends it.
    Sent,
}

/// What held answers to a CANCEL are released by: the INVITE's Call-ID,
/// From-tag and CSeq number, the home of its transaction, and the authenticated
/// peer that cancelled it, if any: two peers may each state one identity.
pub(super) type HeldAs = (String, String, u32, HomeId, Option<Arc<str>>);

/// The answers to a CANCEL an INVITE server transaction holds: the CANCEL's
/// 200 and the INVITE's 487, each as it leaves and where.
pub(super) struct UnsentCancel {
    pub(super) cancel_ok: Option<(Bytes, Toward)>,
    pub(super) terminated: Option<(Bytes, Toward)>,
    /// The key the transaction is held under in `Owner::held_cancels`.
    pub(super) held_as: HeldAs,
    /// The INVITE is still active, its 487 not yet its final: the release
    /// says whether it ends with it
    /// ([`TransactionConfig::consumer_ends_cancelled_reinvite`](crate::TransactionConfig)).
    pub(super) invite_open: bool,
}

/// A CANCEL datagram parked on its INVITE client txn (see
/// [`Transaction::held_cancel`]).
pub(super) struct HeldCancel {
    pub(super) buf: Bytes,
    pub(super) dest: SocketAddr,
    pub(super) wire: CancelWire,
    /// Timer-E pacing for the on-wire datagram (§17.1.2.2). `None` while the
    /// datagram is still [`CancelWire::Held`]; armed, and re-armed from rung
    /// one, by [`super::owner::Owner`]'s `arm_cancel_timers`.
    pub(super) ladder: Option<Ladder>,
}

impl HeldCancel {
    pub(super) fn new(buf: Bytes, dest: SocketAddr, wire: CancelWire) -> Self {
        Self { buf, dest, wire, ladder: None }
    }
}

/// The most dialogs, and reliably offered To-tags, an INVITE client txn
/// remembers: one per fork (RFC 6026 §7.2), bounded against a peer that
/// invents To-tags.
pub(super) const MAX_DIALOGS: usize = 16;

/// A dialog of an INVITE client txn, by its To-tag (one per fork, RFC 3261
/// §12.1.2): the highest CSeq this side sent on it, through this layer or as the
/// INVITE's seed states it, so a BYE this layer sends there numbers above it
/// (§12.2.1.1); whether a BYE ended it, this side's sent or the peer's answered
/// 2xx (§15.1.2); and the ACK of its 2xx once one left, with where it went — the
/// TU's, seen leaving through the layer, or the one the layer built for an orphan
/// (§13.2.2.4). A dialog whose ACK left was held by the TU, or already released
/// by the layer; one a BYE ended draws none.
pub(super) struct InviteDialog {
    pub(super) to_tag: Option<String>,
    pub(super) cseq: u32,
    pub(super) byed: bool,
    pub(super) ack: Option<(Bytes, SocketAddr)>,
}

/// What distinguishes one fresh transaction from another: its identity, its
/// attribution and the state it is born in. Everything else on a
/// [`Transaction`] — cached responses, timer keys, the held CANCEL, the ladder
/// — starts empty and is written by the path that arms it.
pub(super) struct NewTransaction {
    pub(super) id: TxnId,
    pub(super) kind: TxnKind,
    pub(super) method: Method,
    /// The CSeq number of the request this transaction is for.
    pub(super) cseq: u32,
    pub(super) call_id: String,
    pub(super) from_tag: String,
    pub(super) original_request: Option<SipRequest>,
    pub(super) call_ref: Option<String>,
    pub(super) leg_id: Option<String>,
    pub(super) incarnation_mark: Option<String>,
    pub(super) state: TxnState,
    pub(super) destination: Option<SocketAddr>,
    pub(super) home: HomeId,
}

impl Transaction {
    /// The authenticated peer it is with, if any.
    pub(super) fn with_peer(&self) -> Option<&PeerName> {
        let opened_by = || self.back.as_ref()?.peer();
        self.peer.as_ref().map(|peer| &peer.name).or_else(opened_by)
    }

    /// Whom its Call-ID is counted with, the same from its opening to its end: a client
    /// transaction's zone is learned meanwhile, so it counts under none.
    pub(super) fn counted_with(&self) -> Whom<'_> {
        let zone = self.zone.as_ref().filter(|_| self.role() == TxnRole::Server);
        Whom::of(self.with_peer(), zone)
    }

    /// Whether another authenticated peer than `asker`'s opened it, or may have, or
    /// another trust zone than `zone`: only the peer that sent an INVITE cancels it.
    pub(super) fn is_of_another_peer(
        &self,
        asker: Option<&Back>,
        zone: Option<&TrustZone>,
    ) -> bool {
        if self.zone.as_ref() != zone {
            return true;
        }
        match (self.back.as_deref(), asker) {
            (Some(own), Some(asker)) => !own.is_of_the_peer_of(asker),
            (Some(one), None) | (None, Some(one)) => one.is_of_a_known_peer(),
            (None, None) => false,
        }
    }

    /// Where a server transaction's answers go.
    pub(super) fn toward(&self) -> Option<Toward> {
        let (back, zone) = (self.back.clone(), self.zone.clone());
        self.destination.map(|address| Toward::Answer { address, back, zone })
    }

    /// The one constructor every path that puts a transaction in the map uses
    /// — a send, an admitted request, a seed — so the record's shape is written
    /// once. `lifetime` comes from `layer::lifetime`, which arms it.
    pub(super) fn new(head: NewTransaction, lifetime: Lifetime) -> Self {
        let now = tokio::time::Instant::now();
        Self {
            hands_up_refusal_ack: false,
            id: head.id,
            kind: head.kind,
            method: head.method,
            cseq: head.cseq,
            call_id: head.call_id,
            from_tag: head.from_tag,
            original_request: head.original_request.map(Box::new),
            last_response: None,
            last_response_status: None,
            call_ref: head.call_ref,
            leg_id: head.leg_id,
            incarnation_mark: head.incarnation_mark,
            state: head.state,
            destination: head.destination,
            peer: None,
            back: None,
            zone: None,
            home: head.home,
            created_at: now,
            arrived_at: now,
            uas_to_tag: None,
            final_to_tag: None,
            retransmit_key: None,
            timeout_key: None,
            cleanup_key: None,
            held_cancel: None,
            cancel_retransmit_key: None,
            retransmit_buf: None,
            seed_resend: None,
            unsent_ack: None,
            unsent_cancel: None,
            ladder: None,
            timeout_kind: TxnTimeoutKind::Response,
            dead_hop_reported: false,
            invite_left: None,
            past_trying: false,
            dialogs: Vec::new(),
            reliable_offers: Vec::new(),
            answer_origin: None,
            bye_lines: Box::default(),
            lifetime,
            orphaned: false,
            held: None,
            seeded: false,
            copies: None,
            cancel_copies: None,
            final_copies: FinalCopies::default(),
            unsent_2xx: false,
        }
    }

    /// The To-tag this server INVITE transaction has bound: its final's, else
    /// the one pinned on its first >100 response (RFC 3261 §8.2.6.2, §9.2,
    /// §12.1.1). A later early dialog mirrored from a forking downstream does
    /// not move it.
    pub(super) fn bound_to_tag(&self) -> Option<&str> {
        self.final_to_tag.as_deref().or(self.uas_to_tag.as_deref())
    }

    pub(super) fn role(&self) -> TxnRole {
        self.id.as_ref().role()
    }

    /// Whether this client transaction is a non-INVITE Completed on its final:
    /// it sends nothing and hands nothing up any more, whoever holds its call
    /// (RFC 3261 §17.1.2.2).
    pub(super) fn owes_nothing(&self) -> bool {
        self.kind == TxnKind::NonInvite && self.state == TxnState::Completed
    }

    /// Whether this client re-INVITE transaction owes a 2xx nothing, neither
    /// its ACK nor its delivery (RFC 6026 §7.2): in Completed it takes only
    /// repeats of its non-2xx final (§8.4), and one that gave up at Timer B
    /// with no response is over (RFC 3261 §17.1.1.2). A dialling INVITE's
    /// transaction still hands a 2xx up, in Completed or held after it gave
    /// up: the dialog it confirms is ACKed and ended (§13.2.2.4, §15).
    pub(super) fn owes_2xx_nothing(&self) -> bool {
        let reinvite = self.kind == TxnKind::Invite
            && self.original_request.as_deref().is_some_and(|r| r.to().tag().is_some());
        let over_at_timer_b = self.lifetime.gave_up() && self.timeout_kind.is_dead_hop();
        reinvite && (self.state == TxnState::Completed || over_at_timer_b)
    }

    /// The From-tag of the caller whose tagless INVITE opened this server
    /// transaction; `None` for any other transaction.
    pub(super) fn caller_tag(&self) -> Option<&str> {
        let request = self.original_request.as_deref()?;
        let opens_a_dialog = self.role() == TxnRole::Server
            && self.kind == TxnKind::Invite
            && request.to().tag().is_none();
        opens_a_dialog.then_some(self.from_tag.as_str())
    }

    /// This INVITE's dialog under `to_tag`, recorded now when new; `None`
    /// for a new one past [`MAX_DIALOGS`].
    pub(super) fn dialog(&mut self, to_tag: Option<&str>) -> Option<&mut InviteDialog> {
        if let Some(at) = self.dialogs.iter().position(|d| d.to_tag.as_deref() == to_tag) {
            return self.dialogs.get_mut(at);
        }
        if self.dialogs.len() >= MAX_DIALOGS {
            return None;
        }
        let to_tag = to_tag.map(str::to_string);
        // One slot at a time: most INVITEs open one dialog, and a held txn's
        // spare capacity is memory held 64·T1.
        self.dialogs.reserve_exact(1);
        self.dialogs.push(InviteDialog { to_tag, cseq: 0, byed: false, ack: None });
        self.dialogs.last_mut()
    }

    /// Take what this INVITE's seed states of the BYE its late 2xx may draw, a
    /// dialog past [`MAX_DIALOGS`] left out.
    pub(super) fn take_seeded_bye(&mut self, seeded: &SeededBye) {
        for (to_tag, cseq) in &seeded.spent {
            if let Some(dialog) = self.dialog(Some(to_tag)) {
                dialog.cseq = *cseq;
            }
        }
        self.bye_lines = seeded.lines.clone();
    }

    /// A server transaction's key, owned; `None` for a client one.
    pub(super) fn server_key(&self) -> Option<ServerTxnKey> {
        match &self.id {
            TxnId::Server(key) => Some(key.clone()),
            TxnId::Client(_) => None,
        }
    }

    /// The top-Via branch of the request this transaction is for.
    pub(super) fn branch(&self) -> &str {
        match &self.id {
            TxnId::Client(branch) => branch,
            TxnId::Server(key) => key.branch(),
        }
    }
}

pub(super) struct Transaction {
    /// What this transaction is filed under (§17.1.3, §17.2.3).
    pub(super) id: TxnId,
    pub(super) kind: TxnKind,
    /// The method of the request this transaction is for — the CSeq method
    /// of every message on it, and the `method` a rung of its ladder is
    /// counted under.
    pub(super) method: Method,
    /// The CSeq number of the request this transaction is for: the ACK of each
    /// 2xx to an INVITE repeats it (RFC 3261 §13.2.2.4), a timeout names it.
    pub(super) cseq: u32,
    pub(super) call_id: String,
    pub(super) from_tag: String,
    /// The INVITE an INVITE transaction is for; an Accepted client one keeps
    /// its image instead ([`retransmit_buf`](Self::retransmit_buf)). The
    /// CANCEL a stray CANCEL's own server transaction is for, whose To binds
    /// its answer (`layer::bind`), until that transaction takes its final.
    /// The request of any server transaction opened on a connection, until its
    /// final: what refuses it if it is dropped (`layer::unrepeated`). Boxed: a
    /// parsed request is most of a record's size, and any other non-INVITE has
    /// none.
    pub(super) original_request: Option<Box<SipRequest>>,
    /// The datagram replayed on a request retransmit. Refcounted, so caching a
    /// freshly built message keeps its rendered image instead of copying it, and
    /// a replay costs a refcount bump rather than a memcpy of the whole message.
    pub(super) last_response: Option<Bytes>,
    pub(super) last_response_status: Option<u16>,
    pub(super) call_ref: Option<String>,
    pub(super) leg_id: Option<String>,
    /// The `ci` mark of the call incarnation that sent a client request,
    /// read off its Via beside `cr` / `lg`; `None` for a server transaction.
    pub(super) incarnation_mark: Option<String>,
    pub(super) state: TxnState,
    /// Where it sends: a client transaction's request; every response of a
    /// server transaction, its request's response target (RFC 3261 §18.2.2)
    /// fixed when it opened.
    pub(super) destination: Option<SocketAddr>,
    /// A client transaction's: the authenticated peer its request went to, to whom
    /// all it sends goes and whose answers alone it takes; `None` where peers are
    /// not authenticated, and where none is known.
    pub(super) peer: Option<PeerAt>,
    /// The connection a request opened this server transaction on; `None` over
    /// UDP and on a seed.
    pub(super) back: Option<Arc<Back>>,
    /// The trust zone it is with, where nobody authenticates peers and the host tells
    /// zones apart: that of the request a server transaction is for, a client
    /// transaction's as its request states it, else that of its first answer.
    pub(super) zone: Option<TrustZone>,
    /// The home everything it sends leaves from: a server transaction's, the
    /// one its request arrived on; a client transaction's, the one its request
    /// was sent on (ADR-0079). It does not key the transaction.
    pub(super) home: HomeId,
    /// The instant this transaction entered the map — its first send, its
    /// admission or its seed: the origin its timers are measured from, and
    /// what a timer's fire tells it by from a later one on its key. When the
    /// transaction leaves is its [`lifetime`](Self::lifetime)'s alone.
    pub(super) created_at: tokio::time::Instant,
    /// On a server transaction a request opened: the instant that request's
    /// datagram arrived, before [`created_at`](Self::created_at) by its wait
    /// in the inbound queue. `created_at` on any other. No timer reads it.
    pub(super) arrived_at: tokio::time::Instant,
    /// UAS To-tag pinned on the first >100 response (RFC 3261 §17.2.1): the
    /// tag a CANCEL answer and the layer's 487 carry while no final has bound
    /// one (§8.2.6.2, §9.2).
    pub(super) uas_to_tag: Option<String>,
    /// The To-tag the final to this INVITE carried: the dialog's local tag,
    /// fixed from then on — every later response for this transaction or its
    /// CANCEL carries it (§9.2, §12.1.1).
    pub(super) final_to_tag: Option<String>,
    // DelayQueue keys so a txn's timers cancel in O(1).
    pub(super) retransmit_key: Option<Key>,
    pub(super) timeout_key: Option<Key>,
    /// The [`Timer::Cleanup`] at the [`lifetime`](Self::lifetime) deadline.
    pub(super) cleanup_key: Option<Key>,
    /// The CANCEL datagram parked on this INVITE client txn: held while the
    /// branch has drawn no response (RFC 3261 §9.1 — the CANCEL waits for the
    /// first provisional, however late) and flushed on the first 1xx, or on
    /// the wire riding its Timer-E ladder. A held one is cleared unsent when
    /// the txn takes a final first (§9.2) or dies.
    pub(super) held_cancel: Option<HeldCancel>,
    /// The [`Timer::CancelRetransmit`] wheel entry for an on-wire CANCEL —
    /// cancelled in lockstep with the sub-state's resolution (a CANCEL
    /// response, the INVITE's final, txn death), nulled at fire.
    pub(super) cancel_retransmit_key: Option<Key>,
    // Retransmit progression.
    /// The request datagram Timer A/E re-sends — refcounted for the same reason
    /// as [`last_response`](Self::last_response). On an Accepted INVITE client
    /// txn, the INVITE's image, which stands in for `original_request`; `None`
    /// on a Completed non-INVITE client txn, which re-sends nothing.
    pub(super) retransmit_buf: Option<Bytes>,
    /// On a client INVITE seeded `Trying` (ADR-0014): its INVITE, re-sent
    /// at the seed (ADR-0058 X1), taken at that send.
    pub(super) seed_resend: Option<Bytes>,
    /// On a client INVITE that took a non-2xx final: its ACK and where it
    /// goes, held until the consumer releases it or its bound passes
    /// (`layer::held_ack`), taken at that send.
    pub(super) unsent_ack: Option<(Bytes, NextHop)>,
    /// On a server INVITE a CANCEL cancelled: the CANCEL's 200 and the
    /// INVITE's 487, each with where it goes, held until the consumer
    /// releases them or their bound passes (`layer::held_cancel`).
    pub(super) unsent_cancel: Option<Box<UnsentCancel>>,
    /// The Timer A/E ladder for [`retransmit_buf`](Self::retransmit_buf).
    /// `None` until this txn starts retransmitting, and on a server txn until
    /// its non-2xx final arms Timer G.
    pub(super) ladder: Option<Ladder>,
    /// Which [`TxnTimeoutKind`] `fire_timeout` emits for this txn's give-up timer —
    /// stored explicitly wherever the timer is armed (`Response` for Timer B/F,
    /// `Transaction` once the first provisional swaps in the long out-of-dialog
    /// INVITE bound) so the discrimination never compares the armed window
    /// against a magic duration.
    pub(super) timeout_kind: TxnTimeoutKind,
    /// The TU was told at its first-response deadline that this initial
    /// INVITE's hop is dead (ADR-0044): no later timeout of the transaction is
    /// reported again.
    pub(super) dead_hop_reported: bool,
    /// On a seeded INVITE client txn: what was left at
    /// [`created_at`](Self::created_at) of the INVITE bound its first copy
    /// started, in ms, its callee's time to repeat a 2xx at least
    /// (`client_give_up::left_past_a_repeat`). `None` on one whose whole bound runs from there.
    pub(super) invite_left: Option<u64>,
    /// On an INVITE client txn: a provisional above 100 answered it, so the
    /// TU holds a response and is never told the hop is alive.
    pub(super) past_trying: bool,
    /// On an INVITE client txn: the dialogs it opened that a request this
    /// layer sent (a PRACK, an UPDATE, a BYE) or a 2xx named, at most
    /// [`MAX_DIALOGS`]; a 2xx under another To-tag is a forked dialog of its
    /// own (RFC 6026 §7.2).
    pub(super) dialogs: Vec<InviteDialog>,
    /// On an INVITE client txn that carried no offer: the To-tags of the
    /// reliable provisionals that carried one, at most [`MAX_DIALOGS`]. Their
    /// PRACK answered it (RFC 3262 §5), so their 2xx's ACK owes no answer.
    pub(super) reliable_offers: Vec<String>,
    /// On an orphaned INVITE client txn: the `o=` value the answer its ACK
    /// owes states, as the released call handed it over ([`OrphanOrigin`]);
    /// `None`, a fresh origin.
    ///
    /// [`OrphanOrigin`]: super::OrphanOrigin
    pub(super) answer_origin: Option<String>,
    /// On a seeded INVITE client txn: the lines its seed states on the BYE of a
    /// dialog the orphan ends ([`SeededBye`](crate::SeededBye)).
    pub(super) bye_lines: Box<[SipHeader]>,
    /// When this transaction leaves the map, written only by
    /// `layer::lifetime`. An INVITE client txn that gave up is held
    /// [`Hold::GaveUp`](super::lifetime::Hold::GaveUp) in Trying/Proceeding:
    /// its `Timeout` is delivered, a late final is ACKed and handed up
    /// (§17.1.1.3) but a 2xx it owes nothing ([`Self::owes_2xx_nothing`]),
    /// it never times out again, and a CANCEL on it before any provisional
    /// stays held.
    pub(super) lifetime: Lifetime,
    /// The call this transaction served has been released while it was still
    /// open or Accepted (`cancel_txns_for_call`). The layer then closes the
    /// transaction's own obligations — the hop ACK of a non-2xx and Timer D,
    /// the ACK of each 2xx and Timer M, the held CANCEL, Timer B — and
    /// surfaces nothing to the consumer, which holds no state for it any more.
    pub(super) orphaned: bool,
    /// A server INVITE transaction — an admitted initial INVITE or a seed —
    /// whose identity the node's shared refusals hold while it lives, so no
    /// stage ahead of this layer refuses a copy of it; leaving the map
    /// releases the hold.
    pub(super) held: Option<HeldInvite>,
    /// A server INVITE transaction a seed rebuilt from a record, not one a
    /// request this layer received opened: it answers no copy of its own.
    pub(super) seeded: bool,
    /// On a server transaction: the copies of its request (ADR-0063 §1),
    /// from its first arrival. `None` on a seed until its first copy, which
    /// is its first arrival here, and on a client transaction.
    pub(super) copies: Option<Copies>,
    /// On a server INVITE: the copies of a CANCEL of it, from that CANCEL's
    /// first arrival.
    pub(super) cancel_copies: Option<Copies>,
    /// On a client INVITE: the copies of its finals, per To-tag.
    pub(super) final_copies: FinalCopies,
    /// On a server INVITE an Accepted seed rebuilt (ADR-0014): its 2xx has
    /// not left this node, so the first copy of the INVITE draws it (RFC
    /// 6026 §7.1 has an Accepted transaction absorb every other copy).
    pub(super) unsent_2xx: bool,
    /// On a server INVITE: its consumer sent its non-2xx final awaiting the
    /// ACK that confirms it (RFC 3261 §14.1 rule 2), so that ACK is handed up
    /// ([`TransactionLayer::send_refusal_awaiting_ack`](crate::TransactionLayer::send_refusal_awaiting_ack)).
    pub(super) hands_up_refusal_ack: bool,
}
