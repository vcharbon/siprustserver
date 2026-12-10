//! The live per-endpoint state ([`ActorState`]) and the reactor loop
//! ([`run_actor`]) — the `select!` that races inbound reactions, the goal
//! cursor, the timed answer, the PRACK give-up, the reject-hop-ACK watch and
//! the glare retries on ONE task. What each arm DOES lives in its own module:
//! reactions in [`super::react`]/[`super::response`], goal steps in [`super::drive`].
//!
//! The actor drives its endpoint's retransmission ladders on one arm
//! ([`super::client_retransmit`]): a request until its answer, a final to an
//! INVITE until its ACK. It answers idempotently and keeps its inbox open, so
//! it stays reactive long enough for either side's retransmissions to heal a
//! loss (the ack-gated settle barrier, [`super::settle`]).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use sip_message::{CseqDeviation, DelayedAutomatic};

use super::answer::{fire_timed_answer, ForkAnswer, TimedAnswer};
use super::answers::may_renegotiate;
use super::delta::AcceptedDeltaPolicy;
use super::dialog_table::DialogTable;
use super::drive::drive_goal;
use super::early_provisionals::EarlyProvisionals;
use super::ending::Expect;
use super::endpoint::{ActorSpec, Automatics, CtxFeed, Disposition, MediaState};
use super::give_up;
use super::goals::{GoalCursor, GoalStep, RequestKind};
use super::held_acks::HeldAck;
use super::ledger::ObligationKey;
use super::observe::ReceptionObserver;
use super::originate::{originate_reinvite, retry_update, wait_reinvite_retry, wait_update_retry};
use super::react::{default_react, react_queued};
use super::script::{goal_arm_enabled, requeue_parked};
use super::session::DialogKey;
use super::shared_endpoint::{EndpointHandle, Inbox};
use super::state::{Observation, ObservedState};
use crate::realcall::{CallCtx, CallScope, ChallengeResponder};
use crate::{shared_cseq_applier, Agent, Dialog, ServerTxn, StepError};

/// One inbound request parked on a [`Disposition::Scripted`] actor, awaiting
/// the reception goal that consumes it (or a requeue-on-advance auto-react).
pub(super) struct ParkedRequest {
    pub(super) txn: ServerTxn,
    /// Whether this is the dialog-creating INVITE (no To-tag).
    pub(super) initial: bool,
}

/// A non-2xx final we sent to an initial INVITE, awaiting its hop-ACK (RFC 3261 §17.1.1.3), which
/// the receive core claims below `recv_any`: a `select!` arm closes the `reject-final` obligation,
/// and the rejected leg stays reactive until a lost hop-ACK is recovered, Timer-H-bounded.
pub(super) struct PendingRejectAck {
    pub(super) key: ObligationKey,
    pub(super) call_id: String,
    pub(super) branch: String,
}

/// An actor's fatal failure: its role, the goal it failed at as `(kind,
/// index)` — the pending one, or the INVITE goal a final to the establishing
/// INVITE answers; `None` once its goals are exhausted — and the cause. The controller adds
/// the barrier pending at that moment ([`FailedAt`](super::FailedAt)).
#[derive(Debug)]
pub struct ActorFailure {
    pub who: &'static str,
    pub goal: Option<(&'static str, u16)>,
    pub cause: StepError,
}

/// The live per-endpoint state driven by [`run_actor`]. Its transaction and
/// dialog slots are boxed: an endpoint holds only the ones it has.
pub struct ActorState<'c> {
    pub(super) role: &'static str,
    pub(super) agent: Agent,
    pub(super) disposition: Disposition,
    pub(super) media: MediaState,
    pub(super) dialogs: DialogTable,
    pub(super) pending_answer: Option<Box<TimedAnswer>>,
    pub(super) goals: GoalCursor,
    pub(super) obs: ObservedState,
    pub(super) scope: Arc<CallScope>,
    pub(super) ctx: &'c CallCtx,
    pub(super) step_timeout: Duration,
    pub(super) invite_targets: HashMap<&'static str, Agent>,
    pub(super) via: Option<SocketAddr>,
    pub(super) feed: CtxFeed,
    /// Whether this caller has already seen (and anchored) a >100 provisional.
    pub(super) saw_provisional: bool,
    /// CSeq numbers of in-dialog re-INVITEs this leg has ANSWERED (200 sent,
    /// ACK outstanding) — the matching ACK advances the realign sub-flow.
    pub(super) answered_reinvites: HashSet<u32>,
    /// The INVITEs, initial or re-INVITE, this leg answered with a 2xx
    /// carrying its offer (the INVITE was bodyless): until its ACK brings the answer, this leg
    /// has an offer outstanding (RFC 3264 §4), and refuses a peer re-INVITE or
    /// UPDATE `491 Request Pending` (RFC 3261 §14.2, RFC 3311 §5.2).
    pub(super) offered_in_2xx: HashSet<u32>,
    /// A reliable-`183` answer (RFC 3262) awaiting the caller's PRACK: the held UAS INVITE
    /// transaction, answered `200` only once the PRACK arrives (MUST-014). `Some` for a
    /// [`Disposition::ReliableAnswer`] leg between its 183 and the PRACK.
    pub(super) pending_prack_answer: Option<Box<ServerTxn>>,
    /// A [`Disposition::RingThenSilent`] leg's held INVITE server transaction
    /// (180 sent, no final EVER originated by this leg): released only by an
    /// inbound CANCEL — the SUT's no-answer timer firing — which 487s it.
    pub(super) held_silent: Option<Box<ServerTxn>>,
    /// A [`Disposition::Held`] callee's initial INVITE server transaction,
    /// rung, used for early-dialog requests and answered by its goals.
    pub(super) held: Option<Box<ServerTxn>>,
    /// The lost rings of its held INVITE this callee sent again
    /// ([`super::re_ring`]).
    pub(super) rerung: usize,
    /// The To-tags of reliable provisionals no PRACK has acknowledged yet,
    /// each with when it was first sent (RFC 3262 §3, [`super::give_up`]).
    pub(super) unpracked: HashMap<String, Instant>,
    /// The answered INVITE a losing fork's late 200 still owes, and that
    /// fork's tag: sent once the winner's ACK confirms the leg, so the peer
    /// meets it as the later dialog whatever the network loses.
    pub(super) late_loser: Option<Box<(ServerTxn, &'static str)>>,
    /// The session descriptions this endpoint sent, per dialog. Boxed: the
    /// endpoint holds its state for the call.
    pub(super) sessions: Box<super::session::Sessions>,
    /// The early dialogs this callee sent requests on, by local tag: the dialog its 2xx confirms
    /// continues that dialog's CSeq (RFC 3261 §12.2.1.1).
    pub(super) early_dialogs: HashMap<String, Dialog>,
    /// `(dialog tag, RSeq)` of the reliable provisionals PRACKed on this leg: a caller PRACKs each
    /// once per fork (C1/E3); a callee answers a second PRACK of one 481 (RFC 3262 §3).
    pub(super) pracked_rseqs: HashSet<(String, u32)>,
    /// A held callee's `RSeq` per early dialog and its held PRACK answers.
    pub(super) trains: Box<super::provisional::Trains>,
    /// Where the offer of the INVITE transaction rides.
    pub(super) offers: super::offers::Offers,
    /// What this endpoint holds back or refuses, boxed: most calls hold
    /// nothing.
    pub(super) holds: Box<super::answers::Holds>,
    /// Retries the pending renegotiation already took.
    pub(super) reinvite_retries: u32,
    /// A held forking-UAS answer plan (C1/E3): set alongside
    /// `pending_prack_answer` by a RELIABLE [`Disposition::ForkingRing`], so the
    /// PRACK arm answers the INVITE only on the WINNER fork's PRACK (a losing
    /// fork's PRACK is 200'd but does not release the 200-to-INVITE).
    pub(super) fork_answer: Option<ForkAnswer>,
    /// CSeq numbers of the re-INVITEs this caller ORIGINATED whose `reneg`
    /// sub-flow is not yet advanced: keyed by CSeq, so the 2xx ACK is
    /// re-derivable and no lost datagram strands it. Empty on non-`reinvite` legs.
    pub(super) sent_reinvites: HashSet<u32>,
    /// The client transaction of each outstanding originated re-INVITE, by
    /// CSeq, so a non-2xx final (a 491 glare reject) is hop-ACKed (§17.1.1.3).
    /// Cleared in lockstep with `sent_reinvites` on the 2xx or the 491.
    pub(super) sent_reinvite_txns: HashMap<u32, crate::InDialogTxn>,
    /// A pending §14.1 re-INVITE glare RETRY (C4/S5): set when our re-INVITE
    /// drew a 491, fires after the owner/non-owner dwell to re-originate it.
    pub(super) reinvite_retry: Option<Instant>,
    /// Whether the re-INVITE that retry re-originates carries an offer, as
    /// the refused one did.
    pub(super) reinvite_retry_offers: bool,
    /// CSeq numbers of in-dialog UPDATEs we originated awaiting their 200 — an
    /// OUTSTANDING OFFER (RFC 3311 §5.1). Both this and `sent_reinvites`
    /// represent an outstanding offer, so an incoming offer-bearing UPDATE or
    /// re-INVITE while EITHER is non-empty is 491'd (C4/S6 collision).
    pub(super) sent_updates: HashSet<u32>,
    /// A pending UPDATE-collision RETRY (C4/S6): set when our UPDATE drew a 491,
    /// fires after the §14.1-style back-off to re-originate it (UPDATE has no
    /// ACK, so the 491 alone completes its transaction).
    pub(super) update_retry: Option<Instant>,
    /// The early dialog a held callee's last early UPDATE rode (`None`: the
    /// INVITE's own tag): where a refused one is re-sent.
    pub(super) early_update_fork: Option<&'static str>,
    /// C5: a [`Disposition::ReliableAnswerEarlyUpdate`] callee HOLDS the INVITE
    /// 200 across the PRACK, answering it only after an early UPDATE is 200'd
    /// (RFC 3311 §5.1). `true` only for that disposition.
    pub(super) hold_for_early_update: bool,
    /// C5 ordering: whether this early-UPDATE callee's reliable 183 is PRACKed
    /// (RFC 3262 §3) and its early UPDATE 200'd; the held INVITE 200 is
    /// released only once BOTH hold, whichever arrives first.
    pub(super) early_pracked: bool,
    pub(super) early_updated: bool,
    /// Whether this caller has already stamped the first-OPTIONS-ping feed —
    /// so the looped `options_hold` pings stamp `keepalive_ack` exactly once.
    pub(super) saw_options_200: bool,
    /// The probes this actor sent still awaiting their final.
    pub(super) probes: super::probe::Probes,
    /// The strays this actor sent and the one it owes after its end.
    pub(super) strays: Box<super::stray::Strays>,
    /// The late copy this actor owes, if any.
    pub(super) copies: Box<super::late_copy::Copies>,
    /// The re-attempt this caller owes, if any.
    pub(super) reattempts: Box<super::reattempt::Reattempts>,
    /// How this callee answers a new call, and the one it took.
    pub(super) new_calls: Box<super::new_call::NewCalls>,
    /// The provisional this caller's establishing INVITE awaits (`180`, `183`
    /// once it advertised `Supported: 100rel`): the `expected` of the
    /// incidental `WrongStatus` a shed or reject of that INVITE surfaces.
    pub(super) expected_provisional: u16,
    /// The non-2xx INVITE finals sent whose hop-ACK is outstanding, the
    /// initial INVITE's and each refused re-INVITE's: their `select!` arm
    /// closes each one's `reject-final` obligation on its own fulfilment, so a
    /// refusal sent while an earlier one's ACK is lost leaves both watched.
    pub(super) pending_reject_acks: Vec<PendingRejectAck>,
    /// The deferred-auth adapter (RFC 3261 §22.2) on this caller's establishing INVITE
    /// ([`CallEnv::challenge_responder`]): a `401`/`407` to it is ACKed, the responder asked for a
    /// credential and the INVITE resent once ([`crate::ClientInvite::ack_and_resend_with_auth`]).
    /// `None`: a challenge classifies as `status_401/407`.
    pub(super) challenge_responder: Option<Arc<dyn ChallengeResponder>>,
    /// Authenticated INVITE resends still permitted (RFC 3261 §22.2) — `1` when a
    /// [`challenge_responder`](Self::challenge_responder) is wired, else `0`.
    /// Capped so a challenge to the *resent* INVITE surfaces as a plain
    /// `status_401/407` deviation, never an unbounded loop.
    pub(super) auth_retries_left: u8,
    /// A [`Disposition::Scripted`] actor's parked inbound requests, in arrival
    /// order — reception goals consume them; requeue-on-advance auto-reacts
    /// what no remaining goal can consume.
    pub(super) parked: Vec<ParkedRequest>,
    /// The automatic that consumed the script-claimed initial INVITE — parked
    /// OR bound (CANCEL → 487): a later scripted step bound to it fails fast
    /// naming this, never by timeout.
    pub(super) parked_initial_consumed: Option<&'static str>,
    /// The server transaction the nearest preceding `ExpectRequest` consumed —
    /// what a `RespondTemplate`/`Respond` goal answers.
    pub(super) bound: Option<Box<ServerTxn>>,
    /// This actor's cursor into its leg's ordered response-fact log — the
    /// consumption point of the reception goals.
    pub(super) resp_seen: usize,
    /// How many requests of each kind the script has consumed on this leg — the
    /// anchor a parked request's CSeq rank is counted from
    /// ([`super::select::select_parked`]).
    pub(super) consumed_requests: HashMap<RequestKind, usize>,
    /// The ACK body of each in-dialog INVITE 2xx we ACKed, by CSeq (`None`: bodyless), resolved
    /// once: the ACK to a retransmitted 2xx is byte-identical (RFC 3261 §13.2.2.4).
    pub(super) reinvite_ack_bodies: HashMap<u32, Option<String>>,
    /// The plan's lane-chosen stack automatics.
    pub(super) automatics: Automatics,
    /// This actor's ONE CSeq deviation counter (ADR-0024 §6): a shared handle
    /// attached at EVERY dialog-formation point, so all of the leg's dialogs and
    /// their scope-refresh clones number from one step sequence. `None` = stack
    /// numbering.
    pub(super) cseq_dev: Option<Arc<Mutex<CseqDeviation>>>,
    /// Declared delayed automatics (ADR-0024 §6) on this actor's ACK-to-2xx —
    /// per-transaction scoped or unscoped ([`DelayedAutomatic::invite_ordinal`]).
    /// Empty = every ACK fires immediately.
    pub(super) delayed: Vec<DelayedAutomatic>,
    /// Count of INVITE transactions this actor has ORIGINATED (establishing
    /// INVITE, then each in-dialog INVITE, retries included) — the ordinal
    /// space a scoped [`DelayedAutomatic`] names.
    pub(super) originated_invites: usize,
    /// Each outstanding originated re-INVITE's ordinal in that space, by CSeq —
    /// how the 2xx ACK path resolves whether ITS automatic is held.
    pub(super) reinvite_ordinals: HashMap<u32, usize>,
    /// ACKs to re-INVITE 2xx currently HELD by a delayed automatic, fired by
    /// their own reactor arm — so goal progress (the deviation's point: traffic
    /// DURING the hold) never blocks on the hold.
    pub(super) held_acks: Vec<HeldAck>,
    /// The INVITEs this actor took, initial or in-dialog, by their top-Via
    /// branch and sent-by (RFC 3261 §17.2.3), Call-ID, From-tag and CSeq: a
    /// copy of one is a retransmission, never a new call or a new offer.
    pub(super) taken_invites: std::collections::HashSet<String>,
    /// Whether this actor ORIGINATES the dialog — its first goal is an
    /// `Invite`/`InviteTemplate` (fallback: `Disposition::Caller`). Keys the
    /// §14.1 glare owner dwell and the caller attribution.
    pub(super) originates: bool,
    /// The plan's accepted-delta policy (ADR-0024 §6): consulted when a due
    /// reception expectation is confronted with a non-matching but
    /// classifiable inbound, BEFORE the mismatch path. `None` = the hook is
    /// absent and behavior is unchanged.
    pub(super) delta_policy: Option<AcceptedDeltaPolicy>,
    /// The plan's reception observer: invoked with the typed message each
    /// time one of this actor's reception goals consumes one. Purely
    /// observational — it cannot change the run's outcome. `None` = the hook
    /// is absent and behavior (including message retention) is unchanged.
    pub(super) reception_observer: Option<ReceptionObserver>,
    /// The early dialogs this UAS rang on its pending initial INVITE: the
    /// [`DialogSnapshot::early_dialog_count`] source, read only while an
    /// initial-INVITE target is still pending, and the instant a re-ring is
    /// paced from ([`super::re_ring`]).
    pub(super) early_provisionals: EarlyProvisionals,
    /// The endings the call accepts, for the caller's actor only
    /// ([`Expect::NONE`] for every other): an accepted non-2xx final on the
    /// establishing INVITE ends this actor's call cleanly.
    pub(super) accepts: Expect,
    /// The goal that sent the establishing INVITE, as `(kind, index)` — the
    /// step a final to that INVITE answers.
    pub(super) invite_goal: Option<(&'static str, u16)>,
    /// The goal a failure is attributed to when it is not the pending one (a
    /// final to the establishing INVITE fails [`Self::invite_goal`]).
    pub(super) failed_goal: Option<(&'static str, u16)>,
    /// Where this actor's inbound comes from: its own UA (the unshared default)
    /// or the shared endpoint's pump. Taken by [`run_actor`] at entry.
    inbox: Option<Inbox>,
    /// This actor's registration on its SHARED endpoint — a dialog it
    /// originates is bound to it here so the dialog's traffic comes back.
    /// `None` on an unshared endpoint.
    pub(super) endpoint: Option<EndpointHandle>,
}

impl<'c> ActorState<'c> {
    /// Wire a declarative [`ActorSpec`] to the shared observed state, teardown
    /// scope, and timing context. `step_timeout` bounds each goal-guard wait.
    #[allow(clippy::too_many_arguments)] // the plan-knob fan-out mirrors `CallPlan`
    pub fn from_spec(
        spec: ActorSpec,
        obs: ObservedState,
        scope: Arc<CallScope>,
        ctx: &'c CallCtx,
        step_timeout: Duration,
        challenge_responder: Option<Arc<dyn ChallengeResponder>>,
        automatics: Automatics,
        delta_policy: Option<AcceptedDeltaPolicy>,
        reception_observer: Option<ReceptionObserver>,
    ) -> Self {
        let originates = spec.goals.first().is_some_and(|g| {
            matches!(g.step, GoalStep::Invite { .. } | GoalStep::InviteTemplate { .. })
        }) || matches!(spec.disposition, Disposition::Caller);
        let strays = Box::new(super::stray::Strays::new(spec.side_acts.after_end, spec.role, &obs));
        let copies =
            super::late_copy::Copies::new(spec.side_acts.late_copy, spec.role, &obs, &spec.agent)
                .into();
        let reattempts = super::reattempt::Reattempts::new(
            spec.side_acts.reattempt,
            spec.role,
            &obs,
            &spec.agent,
        )
        .into();
        let new_calls = super::new_call::NewCalls::new(spec.side_acts.new_call).into();
        Self {
            role: spec.role,
            agent: spec.agent,
            disposition: spec.disposition,
            media: spec.media,
            dialogs: DialogTable::default(),
            pending_answer: None,
            goals: GoalCursor::new(spec.goals, spec.role, obs.pacing.clone()),
            obs,
            scope,
            ctx,
            step_timeout,
            invite_targets: spec.invite_targets.into_iter().collect(),
            via: spec.via,
            feed: spec.feed,
            saw_provisional: false,
            answered_reinvites: HashSet::new(),
            offered_in_2xx: HashSet::new(),
            pending_prack_answer: None,
            held_silent: None,
            held: None,
            rerung: 0,
            unpracked: HashMap::new(),
            late_loser: None,
            sessions: Box::new(
                super::session::Sessions::new(spec.media.video(), spec.media.codecs())
                    .breaking(spec.media.origin_break()),
            ),
            early_dialogs: HashMap::new(),
            pracked_rseqs: HashSet::new(),
            trains: Default::default(),
            offers: super::offers::Offers::new(spec.media.bare_final()),
            holds: Box::new(super::answers::Holds::new(spec.answers)),
            reinvite_retries: 0,
            fork_answer: None,
            sent_reinvites: HashSet::new(),
            sent_reinvite_txns: HashMap::new(),
            reinvite_retry: None,
            reinvite_retry_offers: false,
            sent_updates: HashSet::new(),
            update_retry: None,
            early_update_fork: None,
            hold_for_early_update: matches!(
                spec.disposition,
                Disposition::ReliableAnswerEarlyUpdate
            ),
            early_pracked: false,
            early_updated: false,
            saw_options_200: false,
            probes: Default::default(),
            strays,
            copies,
            reattempts,
            new_calls,
            expected_provisional: 180,
            pending_reject_acks: Vec::new(),
            auth_retries_left: if challenge_responder.is_some() { 1 } else { 0 },
            challenge_responder,
            parked: Vec::new(),
            parked_initial_consumed: None,
            bound: None,
            resp_seen: 0,
            consumed_requests: HashMap::new(),
            reinvite_ack_bodies: HashMap::new(),
            automatics,
            cseq_dev: spec.cseq.filter(|p| !p.is_identity()).map(shared_cseq_applier),
            delayed: spec.delayed,
            originated_invites: 0,
            reinvite_ordinals: HashMap::new(),
            held_acks: Vec::new(),
            taken_invites: Default::default(),
            originates,
            delta_policy,
            reception_observer,
            early_provisionals: EarlyProvisionals::default(),
            accepts: Expect::NONE,
            invite_goal: None,
            failed_goal: None,
            inbox: None,
            endpoint: None,
        }
    }

    /// Let this (caller) actor end its call cleanly on a final `accepts` covers.
    pub(super) fn accepting(mut self, accepts: Expect) -> Self {
        self.accepts = accepts;
        self
    }

    /// Seat this actor at a SHARED endpoint: inbound arrives through the
    /// endpoint's one pump, and every dialog this actor originates is bound to
    /// it so the dialog's responses and in-dialog requests come back here.
    pub(super) fn on_shared_endpoint(mut self, inbox: Inbox, handle: EndpointHandle) -> Self {
        self.inbox = Some(inbox);
        self.endpoint = Some(handle);
        self
    }

    /// The declared hold for the `ordinal`-th INVITE transaction this actor
    /// originates: a deviation scoped to that ordinal wins over an unscoped one
    /// (which holds every ACK-to-2xx). `None` = no timed hold: the ACK fires
    /// promptly, or never where [`Self::ack_withheld_for`] says so.
    pub(super) fn ack_hold_for(&self, ordinal: usize) -> Option<Duration> {
        let acks = || self.delayed.iter().filter(|d| d.which == sip_message::Automatic::AckTo2xx);
        acks()
            .find(|d| d.invite_ordinal == Some(ordinal))
            .or_else(|| acks().find(|d| d.invite_ordinal.is_none()))
            .and_then(|d| d.delay_ms())
            .map(Duration::from_millis)
    }

    /// Whether a declared automatic withholds the ACK to the 2xx of this
    /// actor's `ordinal`-th originated INVITE (RFC 3261 §13.3.1.4).
    pub(super) fn ack_withheld_for(&self, ordinal: usize) -> bool {
        self.delayed.iter().any(|d| {
            d.which == sip_message::Automatic::AckTo2xx
                && d.invite_ordinal == Some(ordinal)
                && d.hold == sip_message::AutomaticHold::Withheld
        })
    }

    /// The description this endpoint sends on `dialog` in a response or an
    /// ACK or PRACK: its answer to `offer`, or, where the request it answers
    /// made none, its own description as the offer. Out of its media, else the
    /// crate default, so an answer to an INVITE is never bodyless (RFC 3264
    /// §5), [`MediaState::none`] included.
    pub(super) fn answer_to(&mut self, dialog: DialogKey, offer: Option<&[u8]>) -> String {
        let own = self.media.answer_sdp().unwrap_or(crate::ANSWER_SDP);
        match offer {
            Some(offer) => self.sessions.answer(dialog, own, offer),
            None => self.sessions.offer(dialog, own),
        }
    }

    /// The description `uas`'s response under `tag` carries, under its own tag
    /// where `tag` is `None`.
    pub(super) fn uas_answer(&mut self, uas: &mut ServerTxn, tag: Option<&str>) -> String {
        let dialog = DialogKey::of_uas(uas, tag);
        let offer = uas.request().sdp().map(<[u8]>::to_vec);
        self.answer_to(dialog, offer.as_deref())
    }

    /// Whether `uas`'s offer was answered on its dialog and a later exchange
    /// there changed the session since, so its 2xx carries no description.
    pub(super) fn answer_superseded(&mut self, uas: &mut ServerTxn) -> bool {
        let dialog = DialogKey::of_uas(uas, None);
        uas.request().sdp().is_some_and(|offer| self.sessions.superseded(&dialog, offer))
    }

    /// The description the held INVITE's response under `fork` carries, under
    /// the transaction's own tag where `fork` is `None`; `None` with no held
    /// INVITE.
    pub(super) fn held_answer(&mut self, fork: Option<&str>) -> Option<String> {
        let txn = self.held.as_deref_mut()?;
        let dialog = DialogKey::of_uas(txn, fork);
        let offer = txn.request().sdp().map(<[u8]>::to_vec);
        Some(self.answer_to(dialog, offer.as_deref()))
    }

    /// The offer this endpoint makes on `dialog` in a request of its own: its
    /// session description, else `fallback`.
    pub(super) fn reoffer(&mut self, dialog: DialogKey, fallback: &'static str) -> String {
        let own = self.media.reoffer_sdp().unwrap_or(fallback);
        self.sessions.reoffer(dialog, own)
    }
}

/// Drive one endpoint, reacting and progressing its goals in one `select!`, so a goal parked on
/// a barrier never blocks the reactor. The UA outlives the call: it reacts until the controller's
/// verdict drops it, so a re-emitted final is consumed and a request re-sent on an ended dialog
/// answered (RFC 3261 §12.2.2, §15, §17.1.1.3). `Ok(())` once its inbox closes, `Err` on a fatal
/// step naming the pending goal. The state rides boxed: the call-long future holds a pointer.
pub async fn run_actor(mut st: Box<ActorState<'_>>) -> Result<(), ActorFailure> {
    match react_until_done(&mut st).await {
        Ok(()) => Ok(()),
        Err(cause) => {
            let goal = st.failed_goal.or_else(|| st.goals.pending());
            Err(ActorFailure { who: st.role, goal, cause })
        }
    }
}

/// [`run_actor`]'s loop over a borrowed state, so the state is still readable
/// when the loop fails. Its reactions and inbox wait run boxed: a reaction's block
/// is held while it runs, the inbox wait's for as long as the loop idles.
pub(super) async fn react_until_done(st: &mut ActorState<'_>) -> Result<(), StepError> {
    // Clone the Arc-backed handles the reactor arm needs, so the goal / timed
    // arms can borrow disjoint fields of `st` in the same `select!`.
    let agent = st.agent.clone();
    let obs = st.obs.clone();
    let step_timeout = st.step_timeout;
    let role = st.role;
    // Inbound source: this actor's own UA, or — when several actors share the
    // endpoint — the seat its pump delivers to. Same vocabulary either way.
    let mut inbox = st.inbox.take().unwrap_or_else(|| Inbox::Own(agent.clone()));
    loop {
        let give_up_at = give_up::due(st);
        let retransmit_at = st.retransmit_due(); // a request awaiting its answer, or a final its ACK
        let prack_200_at = super::prack_hold::due(st);
        let deferred_at =
            [super::answers::due(st), super::held_pracks::due(st)].into_iter().flatten().min();
        let re_ring = super::re_ring::next(st);
        let late_at =
            [super::stray::late_due(st), super::late_copy::due(st), super::reattempt::due(st)]
                .into_iter()
                .flatten()
                .min();
        tokio::select! {
            inbound = inbox.recv_boxed() => {
                match inbound {
                    Ok(m) => Box::pin(default_react(st, *m)).await?,
                    // A reactor recv deadline is NOT fatal — loop again (a
                    // long_call / options_hold / the 32 s settle silence must
                    // not kill the actor). Only a closed queue is fatal.
                    Err(StepError::Timeout { .. }) => {}
                    Err(StepError::QueueClosed { .. }) => return Ok(()),
                    Err(e) => return Err(e),
                }
            }
            // Reception goals are additionally gated on their consumable being
            // observable (a new response fact / a matching parked request / a
            // bound transaction) — the wait rides THIS arm, never `drive_goal`
            // (a wait inside the body would starve the reactor: the documented
            // inline-pull hazard). Every consumable appears via this actor's
            // own loop body, so the gate is re-evaluated on each iteration.
            ready = st.goals.next_ready(&obs, step_timeout, |s| s.caller_ended_cleanly() && s.leg_idle_or_ended(role)), if st.goals.has_pending() && goal_arm_enabled(st) => {
                if let Some(step) = ready?.map(Box::new) {
                    if matches!(*step, GoalStep::Invite { .. } | GoalStep::InviteTemplate { .. }) {
                        st.invite_goal = st.goals.pending();
                    }
                    // A final already delivered is handled before the CANCEL (RFC 3261 §9.1).
                    if matches!(*step, GoalStep::Cancel { .. }) {
                        Box::pin(react_queued(st, &mut inbox, |st| st.dialogs.pending_invite.is_some())).await?;
                    }
                    Box::pin(drive_goal(st, *step)).await?;
                }
                st.goals.advance();
                // Requeue on advance: auto-react any parked request no
                // remaining goal can consume, so it never starves.
                Box::pin(requeue_parked(st)).await?;
            }
            // The answer is due: first react to whatever landed with it, so a
            // CANCEL that arrived at the same instant 487s the INVITE and the
            // dropped answer never sends a 2xx after it (RFC 3261 §9.2).
            _ = wait_timed_answer(st.pending_answer.as_deref()), if st.pending_answer.is_some() => {
                tokio::task::yield_now().await;
                Box::pin(react_queued(st, &mut inbox, |st| st.pending_answer.is_some())).await?;
                Box::pin(fire_timed_answer(st)).await?;
            }
            // A reliable provisional went 64·T1 without its PRACK.
            _ = give_up::sleep(give_up_at), if give_up_at.is_some() => {
                Box::pin(give_up::fire(st, &mut inbox)).await?;
            }
            // Our non-2xx final's hop-ACK was sighted (the receive core claims
            // it below `recv_any`, so it never surfaces as an inbound) — close
            // the reject-final obligation. This arm is also the wake that lets
            // the exit check below run once the ledger closes.
            i = wait_reject_ack(&agent, &st.pending_reject_acks), if !st.pending_reject_acks.is_empty() => {
                let p = st.pending_reject_acks.remove(i);
                st.obs.record(Observation::ResponseObserved { key: p.key }, Instant::now());
            }
            // The §14.1 re-INVITE glare retry deadline (C4/S5): re-originate the
            // re-INVITE now the owner/non-owner back-off has elapsed — the peer's
            // own re-INVITE was 491'd and is no longer pending, so this retry is
            // 200'd and the round completes.
            _ = wait_reinvite_retry(&st.reinvite_retry), if st.reinvite_retry.is_some() && may_renegotiate(st) => {
                st.reinvite_retry = None;
                let offers = st.reinvite_retry_offers;
                Box::pin(originate_reinvite(st, offers)).await?;
            }
            // The S6 UPDATE-collision retry deadline (C4/S6): re-originate the
            // UPDATE now the peer's colliding offer has cleared.
            _ = wait_update_retry(&st.update_retry), if st.update_retry.is_some() && may_renegotiate(st) => {
                st.update_retry = None;
                Box::pin(retry_update(st)).await?;
            }
            // A held ACK-to-2xx (a declared delayed automatic) coming due: send
            // it and complete the bookkeeping the hold deferred — the eventual
            // send is THIS arm's obligation, so no call finishes un-ACKed.
            _ = super::held_acks::wait_held_ack(&st.held_acks), if !st.held_acks.is_empty() => {
                Box::pin(super::held_acks::fire_due_held_ack(st)).await?;
            }
            _ = super::client_retransmit::wait(retransmit_at), if retransmit_at.is_some() => {
                super::client_retransmit::fire(st).await?;
            }
            _ = give_up::sleep(prack_200_at), if prack_200_at.is_some() => {
                Box::pin(super::prack_hold::fire(st)).await?;
            }
            _ = give_up::sleep(deferred_at), if deferred_at.is_some() => {
                Box::pin(super::answers::fire(st, deferred_at)).await?;
                Box::pin(super::held_pracks::fire(st, deferred_at)).await?;
            }
            _ = super::re_ring::wait(&obs, role, re_ring.as_ref()), if re_ring.is_some() => {
                Box::pin(super::re_ring::fire(st)).await?;
            }
            _ = give_up::sleep(late_at), if late_at.is_some() => {
                Box::pin(super::stray::fire_late(st)).await?;
                Box::pin(super::late_copy::fire(st)).await?;
                Box::pin(super::reattempt::fire(st)).await?;
            }
        }
    }
}

/// Park until the scheduled timed answer is due (or forever if none) — the
/// interruptible ring→answer arm.
async fn wait_timed_answer(pending: Option<&TimedAnswer>) {
    match pending {
        Some(ta) => tokio::time::sleep_until(ta.at).await,
        None => std::future::pending().await,
    }
}

/// Park until one of the pending reject-finals' hop-ACKs is sighted (forever
/// if none), and name it by its index — the fulfilment arm for the
/// obligations [`arm_reject_final`] opened.
async fn wait_reject_ack(agent: &Agent, pending: &[PendingRejectAck]) -> usize {
    if pending.is_empty() {
        return std::future::pending().await;
    }
    let waits = pending.iter().map(|p| Box::pin(agent.hop_ack_fulfilled(&p.call_id, &p.branch)));
    futures::future::select_all(waits).await.1
}
