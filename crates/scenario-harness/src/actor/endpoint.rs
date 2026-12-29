//! The declarative per-endpoint vocabulary: how an endpoint answers its initial
//! INVITE ([`Disposition`]), the media it negotiates ([`MediaState`]), which
//! reactive events feed the load report ([`CtxFeed`]/[`Feed`]), the sub-flow
//! names, and the full endpoint declaration ([`ActorSpec`]). The LIVE state a
//! spec is wired into does NOT live here — see [`super::runner::ActorState`].
//!
//! # Downstream-contract feeding is DECLARATIVE ([`CtxFeed`])
//!
//! Phases / checkpoints / the 18x ringing gate key the load report's case
//! buckets (each body's contract is on its scenario type), and each call body stamps
//! a DIFFERENT trail (the refer body stamps only `referred`/`transferred` and
//! never feeds `mark_ringing`; basic stamps `connected`/`bye_200` and does).
//! So the reactor stamps NOTHING on its own — each [`ActorSpec`] declares
//! exactly which reactive event feeds which label, and an undeclared event
//! feeds nothing. Message ANCHORS are the exception: they are attached
//! generically at reaction time with the message in hand (they are inert
//! unless the shape publishes them and the call is sampled).

use std::net::SocketAddr;
use std::time::Duration;

use sip_message::generators::{InDialogMethod, B2BUA_ALLOW};
use sip_message::{CseqPattern, DelayedAutomatic};

use super::goals::{Goal, GoalStep, RequestKind};
use crate::realcall::CallCtx;
use crate::Agent;

/// The realign sub-flow name every leg's re-INVITE confirm progress is tracked
/// under (the refer `merged` barrier is a conjunction over these).
pub const SUBFLOW_REALIGN: &str = "realign";
/// The sub-flow name a REFER's acceptance (202) advances on the sending leg.
pub const SUBFLOW_REFER: &str = "refer";
/// The sub-flow name a CALLER-initiated in-dialog renegotiation (a re-INVITE's
/// answered-and-ACKed 2xx, or an UPDATE's 200) advances on the sending leg —
/// the barrier the `reinvite` / `prack_update` teardown gates on so the BYE
/// never races the renegotiation's completion.
pub const SUBFLOW_RENEG: &str = "reneg";
/// The sub-flow a CALLER advances once it has PRACKed the reliable provisional —
/// the observed "the early dialog exists AND is acknowledged" fact an early
/// UPDATE (C5, RFC 3311 §5.1) gates on. Distinct from `LegPhase::Early`, which
/// a caller reaches the instant she originates (before any provisional), so it
/// cannot mean "the reliable 183 is in".
pub const SUBFLOW_EARLY: &str = "early_pracked";

/// How an endpoint answers the INITIAL (dialog-creating) INVITE it receives —
/// the endpoint state machine's entry policy. Later in-dialog traffic is always
/// handled reactively by `super::react::default_react`, regardless of
/// disposition.
#[derive(Debug, Clone, Copy)]
pub enum Disposition {
    /// Originates the call; never answers an initial INVITE.
    Caller,
    /// Answers immediately with `200` + the answer SDP (no provisional).
    Answer,
    /// Rings (`180`) then answers `200` after `ring` — an interruptible timed
    /// answer (a CANCEL mid-ring yields `487`, not a stuck answer). A ZERO ring
    /// still emits the 180 (the linear bodies' 180-then-immediate-200 shape).
    RingThenAnswer { ring: Duration },
    /// Rings (`180`) then stays SILENT forever — the ring-then-timeout stimulus
    /// a NO-ANSWER-triggered failover needs: the INVITE server
    /// transaction is held open so the SUT's OWN no-answer timer is what ends
    /// the leg. The SUT's timer-driven CANCEL yields `487` (the same held-txn
    /// path as a mid-ring CANCEL), so the leg settles cleanly under the reroute
    /// with no stuck obligation or leaked server txn.
    RingThenSilent,
    /// Takes the initial INVITE and sends nothing back, not even a `100`: a
    /// dead hop, whose leg is over from the start. Its requester may send it
    /// no CANCEL (RFC 3261 §9.1); one that comes all the same draws the `487`
    /// of [`RingThenSilent`](Self::RingThenSilent).
    Mute,
    /// Rejects the initial INVITE with a final `code` (486/603/…).
    Reject(u16),
    /// Answers RELIABLY (RFC 3262): a `183` carrying `Require:100rel` + `RSeq` +
    /// the answer SDP, then HOLDS the INVITE transaction, answering `200` to the
    /// INVITE only after the caller PRACKs (MUST-014 ordering). The
    /// rerouting/prack winning-leg disposition.
    ReliableAnswer,
    /// Like [`ReliableAnswer`](Self::ReliableAnswer) but HOLDS the `200` to the
    /// INVITE until an EARLY UPDATE has been answered (C5, RFC 3311 §5.1): 183
    /// reliable → PRACK (200'd, INVITE still held) → UPDATE (200'd) → THEN the
    /// final 200 INVITE. The callee for an early-UPDATE (`Script::UpdateEarly`)
    /// establishment, where the caller renegotiates media on the early dialog
    /// before the call is answered.
    ReliableAnswerEarlyUpdate,
    /// A **forking UAS** (C1/E3, RFC 3261 §12.1.2): emits one 18x per tag in
    /// `tags` — DISTINCT explicit To-tags on the ONE retained INVITE server
    /// transaction, as if a proxy downstream had forked — then answers `200`
    /// under the `winner` tag. `reliable: false` → plain `180`s and a timed
    /// answer after `ring` (a CANCEL mid-ring still yields 487, like
    /// [`RingThenAnswer`](Self::RingThenAnswer)); `reliable: true` → each fork's
    /// 18x is a reliable `183` (`Require:100rel`, `RSeq:1`, the answer SDP) and
    /// the `200` waits for the WINNER fork's PRACK (`ring` is unused).
    /// `loser_late_200: Some(tag)` additionally emits a LATE `200` under that
    /// losing tag once the winner's ACK arrives — the §13.2.2.4 loser the
    /// caller must ACK then BYE. A [`ForkWinner::Tag`] winner (and the late-200 loser,
    /// distinct from the winner) must be members of `tags` — enforced at INVITE
    /// time. A [`ForkWinner::Unrung`] winner answers under a fresh To-tag after
    /// every declared fork rang; reliable, its `200` waits for every fork's
    /// PRACK.
    ForkingRing {
        tags: &'static [&'static str],
        winner: ForkWinner,
        ring: Duration,
        reliable: bool,
        loser_late_200: Option<&'static str>,
    },
    /// Never auto-answers by policy. Inbound requests PARK on a per-actor
    /// queue when a remaining scripted goal will consume/answer them; anything
    /// the script never consumes falls through to the reactive core (recorded
    /// as a serviced stray) — peers stay RFC-compliant when the SUT relays
    /// traffic the script never modeled.
    Scripted,
    /// Holds the initial INVITE with no automatic response: the actor's goals
    /// ring it ([`GoalStep::Ring`](super::GoalStep::Ring)), may send requests
    /// on its early dialogs ([`GoalStep::EarlyRequest`](super::GoalStep::EarlyRequest)),
    /// and answer it ([`GoalStep::Answer`](super::GoalStep::Answer)) or reject
    /// it ([`GoalStep::Reject`](super::GoalStep::Reject)). A CANCEL
    /// 487s the held INVITE and drops the remaining goals: no dialog is left
    /// for them to act on.
    Held,
}

/// The fork a [`Disposition::ForkingRing`] callee answers `200` under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkWinner {
    /// The declared fork tag that rang (one of `tags`).
    Tag(&'static str),
    /// A fork that sent no provisional: its `200` carries a fresh To-tag no
    /// 18x announced (RFC 3261 §12.1.2, §13.2.2.4).
    Unrung,
}

/// Per-plan (lane-chosen) stack automatics for scripted endpoints. When set, an
/// inbound INVITE parked on a [`Disposition::Scripted`] actor is answered
/// `100 Trying` immediately (RFC 3261 §17.2.1) — identically on every lane; the
/// `100` never consumes the transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct Automatics {
    pub answer_100_trying: bool,
    /// Do NOT auto-retry a 491'd re-INVITE/UPDATE after the §14.1 dwell. A
    /// capture replay sets it: the pivot scripts the captured retry itself, so
    /// the automatic one would glare with it (two concurrent re-INVITEs the
    /// capture never held).
    pub suppress_491_retry: bool,
}

/// The offer/answer SDP an endpoint negotiates with.
#[derive(Debug, Clone, Copy, Default)]
pub struct MediaState {
    offer: Option<&'static str>,
    answer: Option<&'static str>,
    /// How each description this endpoint sends is framed.
    framing: super::framing::Framing,
    /// What an originated INVITE with no offer carries instead.
    no_offer: Option<super::framing::NoOffer>,
    /// The endpoint's video stream.
    video: super::session::Video,
    /// The endpoint's audio codecs.
    codecs: super::session::Codecs,
    /// A callee's 2xx states no description where its reliable provisional
    /// answered the INVITE's offer.
    bare_final: bool,
    /// See [`Self::answering_where_stated`].
    answers_where_stated: bool,
    /// The break of its own `o=` continuity the endpoint makes once.
    origin_break: Option<super::session::OriginBreak>,
    /// Where the endpoint takes its media, in place of what its text states.
    address: Option<SocketAddr>,
}

impl MediaState {
    /// A caller's media (carries the offer on the INVITE).
    pub fn offer(sdp: &'static str) -> Self {
        Self { offer: Some(sdp), ..Self::default() }
    }

    /// A callee's media (carries the answer on the 2xx).
    pub fn answer(sdp: &'static str) -> Self {
        Self { answer: Some(sdp), ..Self::default() }
    }

    /// Both sides: `offer` rides an originated INVITE, `answer` every answer we
    /// send. Where both ride one dialog, `answer` continues the session `offer`
    /// opened — same `o=` identity, the next `sess-version` (RFC 3264 §8); a
    /// caller answering on its own dialog uses [`Self::offer`] alone.
    pub fn full(offer: &'static str, answer: &'static str) -> Self {
        Self { offer: Some(offer), answer: Some(answer), ..Self::default() }
    }

    /// No media (a signalling-only endpoint).
    pub fn none() -> Self {
        Self::default()
    }

    /// The SDP to answer an inbound offer with — the answer if set, else the
    /// offer (a symmetric endpoint). Used for the 2xx and for reactive re-INVITE
    /// answers; NEVER a bodyless 200 to an offer (RFC 3264 §5).
    pub(super) fn answer_sdp(&self) -> Option<&'static str> {
        self.answer.or(self.offer)
    }

    /// The SDP to offer on an originated INVITE.
    pub(super) fn offer_sdp(&self) -> Option<&'static str> {
        self.offer
    }

    /// The same endpoint making no offer on the INVITEs it originates (RFC
    /// 3261 §13.2.1): its description answers the offer the callee then
    /// makes, and opens its own renegotiations. `body` is what the INVITE
    /// carries instead, a body that is no description.
    pub fn delayed(self, body: Option<super::framing::NoOffer>) -> Self {
        Self { offer: None, answer: self.answer.or(self.offer), no_offer: body, ..self }
    }

    /// The same endpoint framing under `framing` the description its INVITEs,
    /// provisionals, PRACKs, UPDATEs and their 2xx carry; the ACK's
    /// delayed-offer answer and a scripted policy 2xx go as bare SDP.
    pub fn framed(self, framing: super::framing::Framing) -> Self {
        Self { framing, ..self }
    }

    /// The same endpoint with `video` as its video stream.
    pub fn with_video(self, video: super::session::Video) -> Self {
        Self { video, ..self }
    }

    /// The endpoint's video stream.
    pub(super) fn video(&self) -> super::session::Video {
        self.video
    }

    /// The same endpoint stating `codecs` as its audio codecs.
    pub fn with_codecs(self, codecs: super::session::Codecs) -> Self {
        Self { codecs, ..self }
    }

    /// The endpoint's audio codecs.
    pub(super) fn codecs(&self) -> super::session::Codecs {
        self.codecs
    }

    /// The same endpoint stating no description in a 2xx whose answer its
    /// reliable provisional gave (RFC 3261 §13.2.1).
    pub fn with_bare_final(self) -> Self {
        Self { bare_final: true, ..self }
    }

    /// Whether the endpoint's 2xx omits an answer its reliable provisional gave.
    pub(super) fn bare_final(&self) -> bool {
        self.bare_final
    }

    /// Whether the INVITE's offer is answered in a reliable provisional only
    /// where its goal states a description, the dialog's first one included:
    /// the answer may ride any reliable response (RFC 3261 §13.2.1, RFC 3262
    /// §5). An INVITE with no offer still draws the offer in the first.
    pub fn answering_where_stated(self) -> Self {
        Self { answers_where_stated: true, ..self }
    }

    /// See [`Self::answering_where_stated`].
    pub(super) fn answers_where_stated(&self) -> bool {
        self.answers_where_stated
    }

    /// The same endpoint breaking its own `o=` continuity once, by
    /// `origin_break`, on the first description of a new exchange it can make
    /// it on (RFC 3264 §8): a non-compliance of its own.
    pub fn with_origin_break(self, origin_break: super::session::OriginBreak) -> Self {
        Self { origin_break: Some(origin_break), ..self }
    }

    /// The break of its own `o=` continuity the endpoint makes once.
    pub(super) fn origin_break(&self) -> Option<super::session::OriginBreak> {
        self.origin_break
    }

    /// The same endpoint taking its media at `address`: every description it
    /// sends states that IP address, its first stream at that port.
    pub fn with_address(self, address: SocketAddr) -> Self {
        Self { address: Some(address), ..self }
    }

    /// Where the endpoint takes its media, where it is not what its text states.
    pub(super) fn address(&self) -> Option<SocketAddr> {
        self.address
    }

    /// Whether this endpoint negotiates a session: it has an offer or an answer.
    pub fn has_media(&self) -> bool {
        self.offer.is_some() || self.answer.is_some()
    }

    /// Whether this endpoint's originated INVITEs carry an offer.
    pub fn makes_offer(&self) -> bool {
        self.offer.is_some()
    }

    /// How this endpoint frames a description.
    pub fn framing(&self) -> super::framing::Framing {
        self.framing
    }

    /// The body an originated INVITE with no offer carries.
    pub(super) fn no_offer(&self) -> Option<super::framing::NoOffer> {
        self.no_offer
    }

    /// The SDP this endpoint offers on a renegotiation: its own session
    /// description, the offer an offerer made or the answer an answerer gave,
    /// so the session's origin stays one across the call (RFC 3264 §8).
    pub(super) fn reoffer_sdp(&self) -> Option<&'static str> {
        self.offer.or(self.answer)
    }
}

/// One optional `(checkpoint, phase)` stamp pair a reactive event feeds — both
/// default to "stamp nothing" (see the module doc on declarative feeding).
#[derive(Debug, Clone, Copy, Default)]
pub struct Feed {
    pub checkpoint: Option<&'static str>,
    pub phase: Option<&'static str>,
}

impl Feed {
    pub const NONE: Feed = Feed { checkpoint: None, phase: None };

    pub fn new(checkpoint: Option<&'static str>, phase: Option<&'static str>) -> Self {
        Self { checkpoint, phase }
    }

    pub(super) fn stamp(&self, ctx: &CallCtx) {
        if let Some(cp) = self.checkpoint {
            ctx.checkpoint(cp);
        }
        if let Some(ph) = self.phase {
            ctx.phase(ph);
        }
    }
}

/// Which reactive events feed the per-call [`CallCtx`] — the per-body
/// downstream contract (phases / checkpoints / the 18x gate), declared on the
/// spec instead of hardwired in the reactor. Defaults stamp NOTHING.
#[derive(Debug, Clone, Copy, Default)]
pub struct CtxFeed {
    /// Feed `ctx.mark_ringing` from this caller's 18x/answer observations (the
    /// cross-call >99% gate). ONLY the shared-establishment bodies feed it —
    /// the hand-rolled refer/abandon bodies must NOT.
    pub ringing_gate: bool,
    /// Stamped when this caller's establishing INVITE is answered (2xx
    /// received) — `time_to_200` on every current body.
    pub on_answer_rx: Feed,
    /// Stamped on this caller's FIRST >100 provisional (18x/183) — the abandon
    /// body's `time_to_180`. Distinct from the ringing gate (which is a rate,
    /// not a checkpoint).
    pub on_provisional: Feed,
    /// Stamped when the 2xx to this caller's delayed-offer re-INVITE arrives
    /// (after it is ACKed) — the `reinvite` flow's `time_to_reinvite_200` +
    /// `reinvited`.
    pub on_reinvite_ok: Feed,
    /// Stamped when the 200 to this caller's in-dialog UPDATE arrives — the
    /// `prack_update` flow's `time_to_update_200` + `updated`.
    pub on_update_ok: Feed,
    /// Stamped when the 200 to this caller's FIRST in-dialog OPTIONS keepalive
    /// ping arrives — the keepalive flows' `time_to_options_200` +
    /// `keepalive_ack` (first ping only).
    pub on_options_ok: Feed,
    /// Stamped when this UAS leg's answer is confirmed (ACK received) — the
    /// shared establishment's `connected`.
    pub on_ack_rx: Feed,
    /// Stamped when this UAS leg SENDS its 200 to the initial INVITE — the
    /// refer charlie's `time_to_charlie_200` + `transferred`.
    pub on_answer_sent: Feed,
    /// Stamped when this leg RECEIVES its initial (dialog-creating) INVITE — the
    /// rerouted winning leg's `rerouted` (`rerouting_prack.rs:73`).
    pub on_invite_rx: Feed,
    /// Stamped when the `200` to this caller's PRACK arrives — the 100rel
    /// flows' `time_to_prack_200` + `pracked`.
    pub on_prack_ok: Feed,
    /// Stamped when a 2xx to this leg's sent REFER arrives — the refer bob's
    /// `time_to_202` + `referred`.
    pub on_refer_accepted: Feed,
    /// Stamped when the 200 to this leg's own BYE arrives — the shared
    /// teardown's `time_to_bye_200` + `bye_200`.
    pub on_bye_ok: Feed,
}

/// The declarative spec for one endpoint — what a scenario DECLARES; the runner
/// turns it into an [`super::runner::ActorState`] wired to the shared observed
/// state.
pub struct ActorSpec {
    /// The leg name (`"alice"`, `"bob"`, …) — the observed-state key.
    pub role: &'static str,
    /// The endpoint's bound agent.
    pub agent: Agent,
    /// How it answers its initial INVITE.
    pub disposition: Disposition,
    /// The media it negotiates with.
    pub media: MediaState,
    /// Its scripted goals (empty for a purely reactive callee).
    pub goals: Vec<Goal>,
    /// The agents an `Invite` goal can target, by callee role.
    pub invite_targets: Vec<(&'static str, Agent)>,
    /// Route a plan-less `Invite` goal through this address (a proxy/LB);
    /// `None` sends directly to the peer (the SUT-less toy call). An
    /// [`InvitePlan`](crate::realcall::InvitePlan)-carrying goal ignores it
    /// (the plan owns the route).
    pub via: Option<SocketAddr>,
    /// Which reactive events feed phases/checkpoints/the ringing gate — the
    /// per-body downstream contract (defaults stamp nothing).
    pub feed: CtxFeed,
    /// A declared CSeq relative-pattern deviation (ADR-0024 §6). Attached at
    /// EVERY dialog-formation point of this actor with ONE shared step counter,
    /// so a scope-refresh clone never forks it. `None` = stack numbering.
    pub cseq: Option<CseqPattern>,
    /// Declared delayed automatics (ADR-0024 §6): each holds an ACK-to-2xx this
    /// actor owes — scoped via [`DelayedAutomatic::invite_ordinal`] to ONE of
    /// its originated INVITE transactions, or unscoped (every ACK-to-2xx).
    /// Empty = every automatic fires immediately.
    pub delayed: Vec<DelayedAutomatic>,
    /// How the endpoint answers the requests it takes on a dialog and holds
    /// the PRACKs it sends: at once by default ([`super::answers`]).
    pub answers: super::answers::Answers,
    /// What the endpoint sends beside its call's own exchanges: none by
    /// default ([`super::SideActs`]).
    pub side_acts: super::SideActs,
    /// The rule by which an inbound INITIAL INVITE arriving on this actor's
    /// endpoint is THIS actor's, when several actors share the endpoint (see
    /// [`crate::actor::shared_endpoint`]). `None` = the actor claims no inbound
    /// leg: it receives only the dialogs it originates. Ignored on an unshared
    /// endpoint, where every inbound is the sole actor's.
    pub claim: Option<crate::claim::ClaimRule>,
}

/// The methods an actor serves that takes no transfer: a REFER to it draws a
/// `405` (RFC 3261 §21.4.6).
const SERVED_WITHOUT_TRANSFER: &str =
    "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO, NOTIFY, PRACK, MESSAGE";

impl ActorSpec {
    /// The methods the actor serves, as its answers state them in `Allow`:
    /// every one, REFER only where a goal awaits it.
    pub(super) fn serves(&self) -> &'static str {
        let takes_transfer = self.goals.iter().any(|goal| {
            matches!(
                goal.step,
                GoalStep::ExpectRequest { kind: RequestKind::InDialog(InDialogMethod::Refer), .. }
            )
        });
        if takes_transfer {
            B2BUA_ALLOW
        } else {
            SERVED_WITHOUT_TRANSFER
        }
    }

    /// Whether the endpoint withholds its ACK (RFC 3261 §13.3.1.4) or its
    /// PRACK (RFC 3262 §3) until the far end gives up.
    pub fn silent(&self) -> bool {
        self.answers.withholds_prack()
            || self.delayed.iter().any(|d| d.hold == sip_message::AutomaticHold::Withheld)
    }
}
