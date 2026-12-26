//! [`RuleCall`]: the refined, read-only view of the call a rule reads.

use std::collections::BTreeMap;

use call::features::{FeatureActivations, RelayFirst18xStrategy};
use call::helpers::{InviteInProgress, PrackDisposition, RAckTokens};
use call::{
    ALegInviteSnapshot, ActivePeer, Call, CallModelState, CdrEvent, Dialog, ExtMap, Leg, MachineId,
    Obligation, PromotePemState, StateLabel, TransferState,
};

use sip_message::header::HeaderName;
use sip_message::parser::read_stored;
use sip_message::{SipHeader, SipMessage, SipResponse};

use crate::lifecycle::RouteAnswer;

/// The **refined view** of a [`Call`] a rule reads (ADR-0020 X8) — the entire
/// read surface a rule handler, `Match::filter` guard, or service `init` hook
/// gets. A borrowed newtype exposing only the *semantic* call state; there is
/// deliberately **no `Deref` and no raw escape hatch** to the underlying
/// `Call`, so framework internals are not part of the rule-author interface
/// and can change freely. The write side is unchanged: rules mutate only by
/// returning [`RuleAction`](crate::model::RuleAction)s through the executor.
///
/// Hidden by design (the framework-internal fields — do not add accessors for
/// these): `worker_index`,
/// `sampled`/`trace_id`/`root_span_id` (observability), `message_count`,
/// `event_count`,
/// `terminating_refresh_legs`, `a_leg_pending_vias`/`a_leg_pending_cseq`
/// (relay frame state), `limiter` (but its held and target sets), `timers`, `active_rules`,
/// `policy_update_headers`/`policy_update_body`, `billing_context`,
/// `emergency`. Add an accessor only when a real rule needs it — never
/// speculatively.
#[derive(Clone, Copy)]
pub struct RuleCall<'a>(pub(crate) &'a Call, Option<&'a RouteAnswer>);

impl<'a> RuleCall<'a> {
    /// Wrap a call for rule consumption. Built by the engine at the dispatch
    /// boundary (router / seed path); constructing one grants only the narrow
    /// read surface below.
    pub fn new(call: &'a Call) -> Self {
        Self(call, None)
    }

    /// The view a service's `init` reads at call setup: `call` as the setup
    /// routed it, and `route`, the routing answer the setup applied.
    pub fn at_setup(call: &'a Call, route: &'a RouteAnswer) -> Self {
        Self(call, Some(route))
    }

    /// The routing answer the call's setup applied, as a service's `init`
    /// reads it (ADR-0016 X8): the route the setup applied, the first, or
    /// the failover that stood in for a refused one. Its slices are the
    /// ones the route states; [`ext`](Self::ext) also keeps those a refused
    /// route left. `None` outside `init`, and at a setup that applied no route.
    pub fn setup_route(&self) -> Option<&'a RouteAnswer> {
        self.1
    }

    // ── identity / lifecycle ─────────────────────────────────────────────
    pub fn call_ref(&self) -> &'a str {
        &self.0.call_ref
    }
    pub fn state(&self) -> CallModelState {
        self.0.state
    }
    /// What a PRACK in this stack's `tag` dialog naming `rack` draws (RFC 3262
    /// §3): relayed, answered 200 here, or refused 481. `discharged` is the
    /// obligation the engine retired for the turn's own request.
    pub fn prack_disposition(
        &self,
        tag: &str,
        rack: RAckTokens,
        discharged: Option<&Obligation>,
    ) -> PrackDisposition {
        call::helpers::prack_disposition(self.0, tag, rack, discharged)
    }
    /// Whether `obligation` is the caller's ACK of the a-leg's INITIAL answer
    /// rather than of a re-INVITE's 2xx — what tells the `RepeatGiveUp` of the
    /// call's own setup from an in-dialog one (RFC 3261 §13.3.1.4). A rule
    /// answering either give-up may re-author the teardown — its cause, its
    /// CDR, the order the legs go — but not decline it: a call left Active
    /// after an `AckOf2xx` give-up is torn down by the framework with the CORE
    /// verdict (ADR-0032 X5).
    pub fn answers_initial_invite(&self, obligation: &Obligation) -> bool {
        call::helpers::answers_initial_invite(self.0, obligation)
    }
    /// Every machine's current cursor (ADR-0016 X4) — read-only; `SetState` /
    /// `ClearState` are the only writers.
    pub fn sm_cursors(&self) -> &'a BTreeMap<MachineId, StateLabel> {
        &self.0.sm_cursors
    }
    pub fn created_at(&self) -> i64 {
        self.0.created_at
    }

    // ── legs ─────────────────────────────────────────────────────────────
    /// The To-tag the caller knows the call's own dialog by: the a-leg's own
    /// tag once one was minted, else the one any holder of the record derives
    /// for it ([`crate::caller_tags::own`]). A service stating a caller-facing
    /// tag of its own states this one, so every owner of the call names the
    /// dialog alike (ADR-0055 §4).
    pub fn caller_tag(&self) -> String {
        let own = self.0.a_leg.own_tag.clone().filter(|t| !t.is_empty());
        own.unwrap_or_else(|| crate::caller_tags::own(self.0))
    }

    pub fn a_leg(&self) -> &'a Leg {
        &self.0.a_leg
    }
    pub fn b_legs(&self) -> &'a [Leg] {
        &self.0.b_legs
    }
    /// Whether the caller's INVITE took a 2xx.
    pub fn caller_answered(&self) -> bool {
        call::helpers::caller_answered(self.0)
    }
    /// The id the next leg this stack dials takes — the one a `CreateLeg`
    /// ([`crate::model::RuleAction::CreateLeg`]) emitted now mints.
    pub fn next_b_leg_id(&self) -> String {
        call::helpers::next_b_leg_id(self.0)
    }
    /// The routing answers the call dialled, in opening order.
    pub fn attempts(&self) -> &'a [call::Attempt] {
        &self.0.attempts
    }
    /// The id the next attempt opens under — the one a `CreateLeg` emitted
    /// now opens ([`crate::model::RuleAction::CreateLeg`]).
    pub fn next_attempt_id(&self) -> call::AttemptId {
        call::helpers::next_attempt_id(self.0)
    }
    /// The attempt `id` names.
    pub fn attempt(&self, id: call::AttemptId) -> Option<&'a call::Attempt> {
        call::helpers::find_attempt(self.0, id)
    }
    /// The read-only snapshot of the original a-leg INVITE (URI/headers/body).
    pub fn a_leg_invite(&self) -> &'a ALegInviteSnapshot {
        &self.0.a_leg_invite
    }

    // ── routing / decision ───────────────────────────────────────────────
    /// The opaque decision-layer token (carries the reroute plan, ADR-0017).
    pub fn callback_context(&self) -> Option<&'a str> {
        self.0.callback_context.as_deref()
    }
    pub fn features(&self) -> Option<&'a FeatureActivations> {
        self.0.features.as_deref()
    }
    pub fn active_peer(&self) -> Option<&'a ActivePeer> {
        self.0.active_peer.as_ref()
    }
    /// The caller-facing dialog fronting `b_leg_id`'s dialog with peer tag
    /// `b_tag` ([`call::Dialog::fronts`]).
    pub fn fronting_dialog(&self, b_leg_id: &str, b_tag: &str) -> Option<&'a Dialog> {
        call::helpers::fronting_dialog(self.0, b_leg_id, b_tag)
    }
    /// Both peered leg ids (`active_peer`), or empty when split.
    pub fn all_peered_legs(&self) -> Vec<String> {
        call::helpers::all_peered_legs(self.0)
    }
    /// Whether `leg_id` carries the call ([`call::helpers::carries_call`]): an
    /// in-dialog transaction timeout there ends the call, one on any other leg
    /// that leg alone (ADR-0068).
    pub fn carries_call(&self, leg_id: &str) -> bool {
        call::helpers::carries_call(self.0, leg_id)
    }
    /// The leg the originator's is bridged to, while it is not going away
    /// ([`call::helpers::bridged_peer`]). A leg dialled beside it is no part of
    /// the setup.
    pub fn bridged_peer(&self) -> Option<&'a str> {
        call::helpers::bridged_peer(self.0)
    }
    /// The legs that carry the call ([`call::helpers::call_carrying_legs`]),
    /// the originator's first.
    pub fn call_carrying_legs(&self) -> Vec<&'a str> {
        call::helpers::call_carrying_legs(self.0)
    }
    /// What holds an INVITE transaction in progress on the dialog a re-INVITE
    /// of this stack toward `leg_id` rides ([`call::helpers::carrying_dialog`]),
    /// as that re-INVITE's own guard reads it (RFC 3261 §14.1,
    /// [`call::helpers::invite_in_progress`]). `None`: a re-INVITE may leave.
    pub fn invite_in_progress(&self, leg_id: &str) -> Option<InviteInProgress> {
        let leg = call::helpers::find_leg(self.0, leg_id)?;
        let dialog = call::helpers::carrying_dialog(leg)?;
        call::helpers::invite_in_progress(self.0, leg_id, &dialog.id())
    }
    /// The CSeq of the peer's INVITE refused on that same dialog whose ACK
    /// has not arrived ([`call::helpers::refusal_unacknowledged`]): a
    /// re-INVITE of this stack there waits for it (RFC 3261 §14.1 rule 2).
    pub fn refusal_unacknowledged(&self, leg_id: &str) -> Option<i64> {
        let leg = call::helpers::find_leg(self.0, leg_id)?;
        let dialog = call::helpers::carrying_dialog(leg)?;
        call::helpers::refusal_unacknowledged(self.0, leg_id, &dialog.id())
    }
    /// The `Reason` lines (RFC 3326) the CANCEL this stack sent `leg_id`'s
    /// INVITE carried, as it sent them, read from the CANCEL's image the leg
    /// keeps; empty where it sent none, stated none, or keeps no image that
    /// reads.
    pub fn cancel_reason_sent(&self, leg_id: &str) -> Vec<(String, String)> {
        let leg = call::helpers::find_leg(self.0, leg_id);
        let image = leg.and_then(Leg::outbound_invite).and_then(|i| i.cancel_image.as_deref());
        let Some(Ok(SipMessage::Request(sent))) = image.map(read_stored) else {
            return Vec::new();
        };
        let reason = |line: &&SipHeader| HeaderName::Reason.matches(line.name.as_str());
        let line = |line: &SipHeader| (line.name.to_string(), line.value.to_string());
        sent.headers().iter().filter(reason).map(line).collect()
    }

    // ── admission ──────────────────────────────────────────────────────────
    /// The set the call limiter last stated it holds for the call: what a
    /// service computes its next replacement from
    /// ([`crate::model::RuleAction::ReplaceAdmissionSet`]), never from an admit
    /// whose answer it has not seen.
    pub fn limiter_held(&self) -> &'a [call::LimiterEntry] {
        self.0.limiter.held()
    }
    /// The set the call's latest admit asked for, from the turn that sends
    /// it (a replacement's) or from its report (a consult's); after a refused
    /// or superseded change, the held set. With
    /// [`limiter_held`](Self::limiter_held), what a service tells a confirmed
    /// hold from an unconfirmed add.
    pub fn limiter_target(&self) -> &'a [call::LimiterEntry] {
        self.0.limiter.target()
    }

    // ── service slices (typed data backing; the cursor lives in sm_cursors) ──
    pub fn ext(&self) -> Option<&'a ExtMap> {
        self.0.ext.as_ref()
    }
    pub fn transfer_state(&self) -> Option<&'a TransferState> {
        self.0.transfer.as_ref()
    }
    pub fn transfer_active(&self) -> bool {
        call::helpers::transfer_active(self.0)
    }
    /// The routing decision directed LOCAL REFER processing (`features.refer`)
    /// — the gate on the transfer seed rules.
    pub fn refer_processed_locally(&self) -> bool {
        call::helpers::refer_processed_locally(self.0)
    }
    pub fn relay_first_18x_strategy(&self) -> Option<RelayFirst18xStrategy> {
        call::helpers::relay_first_18x_strategy(self.0)
    }
    pub fn relay_first_18x_first_relayed(&self) -> bool {
        call::helpers::relay_first_18x_first_relayed(self.0)
    }
    pub fn relay_first_18x_stored_a_tag(&self) -> Option<&'a str> {
        call::helpers::relay_first_18x_stored_a_tag(self.0)
    }
    /// The active `Relay18xMessages` policy (defaults to `FIRST`).
    pub fn relay_first_18x_messages(&self) -> call::features::Relay18xMessages {
        call::helpers::relay_first_18x_messages(self.0)
    }
    /// Whether an 18x with this *upstream* status value was already relayed
    /// (the `ONE_PER_VALUE` dedupe test).
    pub fn relay_first_18x_value_relayed(&self, status: u16) -> bool {
        call::helpers::relay_first_18x_value_relayed(self.0, status)
    }
    pub fn promote_pem_state(&self) -> Option<&'a PromotePemState> {
        self.0.promote_pem.as_ref()
    }
    pub fn promote_pem_promoted(&self) -> bool {
        call::helpers::promote_pem_promoted(self.0)
    }
    pub fn promote_pem_window_open(&self) -> bool {
        call::helpers::promote_pem_window_open(self.0)
    }
    /// The SDP cached on a b-leg early dialog: `fake-prack`'s, else the answer
    /// it gave in a reliable provisional shown to no one reliably.
    pub fn cached_sdp_for_leg_dialog(&self, leg_id: &str, b_tag: &str) -> Option<&'a [u8]> {
        call::helpers::cached_sdp_for_leg_dialog(self.0, leg_id, b_tag)
    }
    /// The answer a reliable provisional of `leg_id`, shown to no one
    /// reliably, gave the offer of the INVITE `resp` is a final to
    /// ([`call::helpers::reliable::reliable_answer`]).
    pub fn reliable_answer(&self, leg_id: &str, resp: &SipResponse) -> Option<&'a [u8]> {
        let tag = resp.to().tag()?;
        call::helpers::reliable::reliable_answer(self.0, leg_id, tag, resp.cseq().seq())
    }

    // ── subscribed release events + established-call reroute ──────────────────
    /// The release events the decision backend subscribed to on the last
    /// applied `Route` (written via `SetSubscriptions` / `apply_route`).
    pub fn subscriptions(&self) -> &'a [call::ReleaseEventKind] {
        &self.0.subscriptions
    }
    /// Whether the backend subscribed to `event` — the gate that decides
    /// consult-the-engine vs act-locally when the event fires.
    pub fn subscribed(&self, event: call::ReleaseEventKind) -> bool {
        self.0.subscriptions.contains(&event)
    }
    /// The in-flight established-call reroute slice (written via `SetReroute`).
    pub fn reroute_state(&self) -> Option<&'a call::RerouteState> {
        self.0.reroute.as_ref()
    }
    /// Whether an established-call reroute is in flight (the activation guard
    /// for the `release-reroute` rules, mirroring `transfer_active`).
    pub fn reroute_active(&self) -> bool {
        self.0.reroute.is_some()
    }
    /// Whether a release event's consult (`ReleaseAsyncHttp`) awaits its
    /// answer: the event fired and its treatment is not decided yet.
    pub fn release_awaited(&self) -> bool {
        self.0.awaited.iter().any(|r| matches!(r, call::OffTurnRequest::Release { .. }))
    }

    // ── timers ───────────────────────────────────────────────────────────
    /// How many times `key` was snoozed since it was last armed fresh
    /// (`RuleAction::SnoozeTimer`).
    pub fn snoozes(&self, key: &call::TimerKey) -> u32 {
        call::helpers::snoozes(self.0, key)
    }

    // ── bookkeeping (read-only; written via `AddCdrEvent`) ───────────────
    pub fn cdr_events(&self) -> &'a [CdrEvent] {
        &self.0.cdr_events
    }
    /// The count of decisions applied to the call so far — the ordinal every
    /// message and event written now is stamped with; `0` before the first
    /// decision. A service records its own marks under the same ordinal.
    pub fn decision_ordinal(&self) -> u32 {
        self.0.decision_ordinal
    }
}
