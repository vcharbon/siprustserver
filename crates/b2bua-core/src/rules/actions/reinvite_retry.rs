//! This stack's own re-INVITE its target refuses for now (ADR-0075): a 491
//! (RFC 3261 §14.1), or a 500 with a `Retry-After` (§21.5.1, §20.33), to a
//! re-INVITE that has retries left ([`call::InviteExchange::retries_left`])
//! is no answer the rules read. Its round closes as a non-2xx closes any
//! (§17.1.1.3); the refused request is kept on its dialog
//! ([`call::Dialog::retry_waits`]), which counts an INVITE in progress
//! meanwhile, and leaves again when the leg's [`TimerType::ReinviteRetry`]
//! fires: the same request under the dialog's next CSeq and a new branch.
//! The wait is a 500's `Retry-After`, else §14.1's: 2.1–4 s on a leg this
//! stack dialled, whose Call-ID is this stack's, and up to 2 s on the
//! caller's; never under [`WAIT_STEP_MS`], so the retry never leaves on the
//! refusal's own instant. A retry due while this stack's refusal of an INVITE
//! of the peer's on that dialog awaits its ACK (§14.1 rule 2) is kept
//! [`InviteExchange::due`] and its timer armed at that refusal's Timer H: it
//! leaves in the turn of that ACK ([`ActionExecutor::release_due_reinvite`]),
//! or at Timer H, unless a newer refusal awaits its own then. A re-INVITE
//! taking retries, asked while such a refusal awaits its ACK, waits the same
//! way before its first send ([`ActionExecutor::defer_reinvite`]). An ACK
//! that arrives before the retry is due releases nothing. A `Retry-After` past [`MAX_RETRY_AFTER_SEC`], a
//! refusal of the last retry, or one arriving while its leg or the call is
//! going away is the request's answer; a leg or call going away during the
//! wait drops the retry, and nothing reads the refusal.

use b2bua_sdk::glare_wait::{glare_wait_ms, GlareBand, WAIT_STEP_MS};
use call::helpers::{
    bump_our_cseq, leg_is_going_away, open_sent_invite, refusal_unacknowledged, update_dialog,
    RecordHolder, Resolved,
};
use call::{Call, Dialog, DialogId, InviteExchange, RequestRecord, TimerKey, TimerType, TxnKind};
use sip_message::header::retry_after_seconds;
use sip_message::{HeaderName, Method, SipMessage, SipResponse};

use crate::effects::{
    HandlerEffects, OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance,
};
use crate::rules::relay::note_offer_settled;
use b2bua_sdk::event::CallEvent;

use super::request_record::sent_request;
use super::select::leg_at;
use super::ActionExecutor;

/// The times a re-INVITE asking for it is sent again after a refusal for now.
pub(crate) const RETRIES: u8 = 3;

/// The longest `Retry-After` waited for; one past it is the request's answer.
const MAX_RETRY_AFTER_SEC: u32 = 10;

impl ActionExecutor<'_> {
    /// Keep the own re-INVITE `event`'s final refuses for now on `leg_id`
    /// and arm its retry (module doc), or take in a copy of a refusal an
    /// earlier send of the same request drew. Whether it did: the rules then
    /// read nothing of `event`.
    pub(super) fn hold_refused_reinvite(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        event: &CallEvent,
        leg_id: &str,
        resolved: &Resolved,
    ) -> bool {
        let Some(resp) = refusal(event) else { return false };
        let Some(id) = resolved.dialog.as_ref() else { return false };
        let Some(d) =
            leg_at(call, leg_id).and_then(|l| l.dialogs.by_tags(&id.our_tag, &id.peer_tag))
        else {
            return false;
        };
        if refuses_earlier_send(d, resp) {
            return true;
        }
        let Some(record) = untaken_last_sent(d, resp) else { return false };
        let retries = record.invite.as_ref().map_or(0, |x| x.retries_left);
        if retries == 0 || !may_retry(call, leg_id) {
            return false;
        }
        let Some(wait_ms) = self.wait_ms(call, leg_id, resp) else { return false };
        let kept = Box::new(record);
        update_dialog(call, leg_id, id, |d| d.retry_waits = Some(kept));
        self.schedule(call, fx, TimerKey::leg(TimerType::ReinviteRetry, leg_id), wait_ms);
        true
    }

    /// Keep `record`, this stack's own re-INVITE built for `leg_id`'s dialog
    /// `id` while a refusal of the peer's INVITE there awaits its ACK, unsent:
    /// it waits as a retry that is due does (module doc), and its leaving
    /// spends none of the retries it holds.
    pub(crate) fn defer_reinvite(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
        mut record: RequestRecord,
    ) {
        if let Some(x) = record.invite.as_mut() {
            x.retries_left = x.retries_left.saturating_add(1);
            x.kept_unsent = true;
        }
        let kept = Box::new(record);
        update_dialog(call, leg_id, id, |d| d.retry_waits = Some(kept));
        self.await_refusals_ack(call, fx, leg_id, id);
    }

    /// The [`TimerType::ReinviteRetry`] of `key` fired: the re-INVITE its
    /// leg's dialog keeps leaves ([`Self::send_kept`]), or waits for the ACK
    /// of this stack's refusal of the peer's INVITE there (module doc), a
    /// refusal whose Timer H passed dropped first.
    pub(crate) fn retry_reinvite(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        key: &TimerKey,
    ) {
        call::helpers::expire_refused_invites(call, self.now_ms);
        let Some(leg_id) = key.leg_id() else { return };
        let Some((id, kept)) = kept_on(call, leg_id) else { return };
        if may_retry(call, leg_id) && self.await_refusals_ack(call, fx, leg_id, &id) {
            return;
        }
        self.send_kept(call, fx, leg_id, &id, kept);
    }

    /// The peer of `leg_id` ACKed this stack's refusal of its INVITE: the
    /// re-INVITE that waited for that ACK alone leaves in its turn, its timer
    /// disarmed.
    pub(crate) fn release_due_reinvite(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
    ) {
        let Some((id, kept)) = kept_on(call, leg_id) else { return };
        let due = kept.invite.as_ref().is_some_and(|x| x.due);
        if !due || refusal_unacknowledged(call, leg_id, &id).is_some() {
            return;
        }
        self.disarm(call, fx, &TimerKey::leg(TimerType::ReinviteRetry, leg_id));
        self.send_kept(call, fx, leg_id, &id, kept);
    }

    /// Where this stack's refusal of the peer's INVITE on `leg_id`'s dialog
    /// `id` awaits its ACK, mark the re-INVITE kept there due and arm its
    /// timer at that refusal's Timer H; whether one does.
    fn await_refusals_ack(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
    ) -> bool {
        let dialog =
            leg_at(call, leg_id).and_then(|l| l.dialogs.by_tags(&id.our_tag, &id.peer_tag));
        let Some(refused) = dialog.and_then(|d| d.refused_invite) else { return false };
        update_dialog(call, leg_id, id, |d| {
            if let Some(x) = d.retry_waits.as_mut().and_then(|kept| kept.invite.as_mut()) {
                x.due = true;
            }
        });
        let left_ms = refused.timer_h_at_ms.saturating_sub(self.now_ms);
        self.schedule(call, fx, TimerKey::leg(TimerType::ReinviteRetry, leg_id), left_ms);
        true
    }

    /// The re-INVITE `kept` on `leg_id`'s dialog `id` leaves, with one retry
    /// less, unless the leg is going away. One that left leaves again as it
    /// left, not handed the rewrite point again
    /// ([`HandlerEffects::send_as_left`]); one kept unsent is handed it on
    /// this, its first send.
    fn send_kept(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
        kept: RequestRecord,
    ) {
        update_dialog(call, leg_id, id, |d| d.retry_waits = None);
        if !may_retry(call, leg_id) || !self.invite_may_leave(call, leg_id, id, "re-INVITE retry") {
            return;
        }
        let Some((request, destination)) = self.resend(call, leg_id, id, &kept) else { return };
        let first_send = kept.invite.as_ref().is_some_and(|x| x.kept_unsent);
        let retries_left = kept.invite.as_ref().map_or(0, |x| x.retries_left).saturating_sub(1);
        let exchange = InviteExchange {
            retries_left,
            retry_of: Some(kept.first_cseq()),
            ..Default::default()
        };
        let retry = RequestRecord {
            outbound_cseq: i64::from(request.cseq().seq()),
            sent: Some(sent_request(&request, &destination)),
            deadline_ms: Some(self.config.invite_bound_ends_at(self.now_ms)),
            relayed_by: self.owners.this.clone(),
            invite: Some(exchange),
            ..kept
        };
        bump_our_cseq(call, leg_id, id);
        open_sent_invite(call, leg_id, id, retry);
        let effect = OutboundSipEffect {
            body: OutboundBody::Request(request),
            mode: OutboundTxnMode::NewClient(TxnKind::Invite),
            destination,
            label: format!("re-INVITE again → {leg_id}"),
            leg_id: Some(leg_id.to_string()),
            provenance: Provenance::Authored,
            from_leg: None,
        };
        if first_send {
            fx.outbound.push(effect);
        } else {
            fx.send_as_left(effect);
        }
    }

    /// The wait before `resp`'s refused re-INVITE on `leg_id` leaves again
    /// (module doc); `None` where a 500's `Retry-After` asks past
    /// [`MAX_RETRY_AFTER_SEC`].
    fn wait_ms(&mut self, call: &Call, leg_id: &str, resp: &SipResponse) -> Option<i64> {
        if let Some(sec) = later(resp) {
            let asked = i64::from(sec).saturating_mul(1_000).max(WAIT_STEP_MS);
            return (sec <= MAX_RETRY_AFTER_SEC).then_some(asked);
        }
        let band =
            if leg_id == call.a_leg.leg_id { GlareBand::NotOwner } else { GlareBand::CallIdOwner };
        Some(glare_wait_ms(band, self.turn.ids.draw()))
    }
}

/// The own re-INVITE a dialog of `leg_id` keeps to send ([`Dialog::retry_waits`]),
/// and that dialog.
fn kept_on(call: &Call, leg_id: &str) -> Option<(DialogId, RequestRecord)> {
    let dialogs = &leg_at(call, leg_id)?.dialogs;
    dialogs.iter().find_map(|d| d.retry_waits.as_deref().map(|r| (d.id(), r.clone())))
}

/// `event`'s response when it is a final to an INVITE refusing it for now:
/// 491, or 500 stating a `Retry-After`.
fn refusal(event: &CallEvent) -> Option<&SipResponse> {
    let CallEvent::Sip { message, .. } = event else { return None };
    let SipMessage::Response(resp) = message.as_ref() else { return None };
    let for_now = resp.status() == 491 || later(resp).is_some();
    (for_now && resp.cseq().method() == Method::Invite).then_some(resp)
}

/// The `Retry-After` of `resp` when it is a 500 stating one (RFC 3261
/// §20.33): a 491's wait is §14.1's, whatever it states.
fn later(resp: &SipResponse) -> Option<u32> {
    if resp.status() != 500 {
        return None;
    }
    retry_after_seconds(resp.raw_text(HeaderName::RetryAfter))
}

/// Whether `resp` refuses an earlier send of the own re-INVITE `d` waits to
/// send again or has sent again: a copy of the refusal that drew the wait,
/// or of one to a send its retry already replaced.
fn refuses_earlier_send(d: &Dialog, resp: &SipResponse) -> bool {
    let cseq = i64::from(resp.cseq().seq());
    let kept = d.retry_waits.as_deref().is_some_and(|kept| answers(kept, resp));
    let replaced = d.sent_invite.as_ref().is_some_and(|last| {
        last.is_own() && last.outbound_cseq > cseq && last.first_cseq() <= cseq
    });
    kept || replaced
}

/// Record what `resp`, not kept from the rules by
/// [`ActionExecutor::hold_refused_reinvite`], makes of the offer in the
/// request it answers on `leg_id` ([`note_offer_settled`]): the answered
/// record `resolved` names, or this stack's own re-INVITE. One that refreshes a
/// session (ADR-0094) is then the answered record: a refusal closes its round
/// before the rules read it, and nothing else would name it to them.
pub(crate) fn offer_answered(
    call: &mut Call,
    leg_id: &str,
    resolved: &mut Resolved,
    resp: &SipResponse,
) {
    let own = own_reinvite_answered(call, leg_id, resolved, resp);
    if let Some((holder, record)) = resolved.record.as_deref().or(own.as_ref()) {
        note_offer_settled(call, leg_id, (holder, record), Some(resp.status()));
    }
    if let Some(refresh) = own.filter(|(_, record)| record.is_session_refresh()) {
        resolved.record = Some(Box::new(refresh));
    }
}

/// The re-INVITE of this stack's own that `resp`, resolved to the dialog
/// `resolved` names on `leg_id`, answers, no 2xx taken for it yet, and where
/// it is kept: its dialog's INVITE exchange settles it, so no answered record
/// names it ([`RequestRecord::awaits_final`]).
fn own_reinvite_answered(
    call: &Call,
    leg_id: &str,
    resolved: &Resolved,
    resp: &SipResponse,
) -> Option<(RecordHolder, RequestRecord)> {
    if resp.cseq().method() != Method::Invite {
        return None;
    }
    let id = resolved.dialog.as_ref()?;
    let d = leg_at(call, leg_id)?.dialogs.by_tags(&id.our_tag, &id.peer_tag)?;
    Some((RecordHolder::Dialog(id.clone()), untaken_last_sent(d, resp)?))
}

/// The own re-INVITE `d` last sent, when `resp` answers it with no 2xx
/// taken for it.
fn untaken_last_sent(d: &Dialog, resp: &SipResponse) -> Option<RequestRecord> {
    let last = d.sent_invite.as_ref()?;
    let untaken = !last.invite.as_ref().is_some_and(InviteExchange::taken);
    (last.is_own() && untaken && answers(last, resp)).then(|| last.clone())
}

/// Whether `resp` answers `record`'s transaction: its CSeq number and the
/// branch it left on (RFC 3261 §17.1.3), compared ignoring case (§7.3.1).
fn answers(record: &RequestRecord, resp: &SipResponse) -> bool {
    let branch = resp.top_via().branch();
    record.outbound_cseq == i64::from(resp.cseq().seq())
        && record.branch().zip(branch).is_some_and(|(r, b)| r.eq_ignore_ascii_case(b))
}

/// Whether a re-INVITE on `leg_id` may still wait for, or take, its retry:
/// the leg is on the record and neither it nor the call is going away.
fn may_retry(call: &Call, leg_id: &str) -> bool {
    leg_at(call, leg_id).is_some_and(|leg| !leg_is_going_away(call.state, leg))
}
