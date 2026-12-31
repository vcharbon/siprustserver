//! This stack as the notifier of a dialog's subscriptions ([`Subscription`],
//! ADR-0055 §2), and the order of its requests behind its own NOTIFY there.
//!
//! - A NOTIFY on a subscription that is terminated is refused: once one
//!   stating `terminated` was asked for, or a final or timeout ended it, no
//!   NOTIFY leaves on it (RFC 6665 §4.2.2), whoever asks.
//! - A NOTIFY or BYE asked for while a NOTIFY of this stack on the same dialog
//!   awaits its final is queued as what it says, and composed when that final
//!   comes or the [`TimerType::NotifyAnswerCap`] fires, at most 8·T1 after the
//!   NOTIFY left: it takes the dialog's next CSeq then, so loss and
//!   retransmission never deliver this stack's requests out of CSeq order
//!   (RFC 3261 §12.2.2).
//! - A final that removes the subscription, or the NOTIFY's timeout, ends it
//!   and drops its queued NOTIFYs; the rest of the queue still leaves.
//!
//! The record rides the dialog and the cap the ledger, so a restored copy of
//! the call resumes the wait and composes what it releases itself.

use call::helpers::{find_leg, RecordHolder};
use call::{
    Behind, Call, DialogId, DialogState, DialogUsage, NotifyInFlight, Queued, QueuedRequest,
    RequestRecord, Subscription, SubscriptionState, TimerKey, TimerType,
};
use sip_message::header::{Event, HeaderValue, SubscriptionState as SubscriptionStateLine};
use sip_message::SipStr;

use crate::effects::HandlerEffects;
use crate::rules::method_table::subscription_key;

use super::select::leg_at;
use super::ActionExecutor;

/// The finals to a NOTIFY that remove its subscription (RFC 6665 §4.2.2).
const SUBSCRIPTION_ENDING: [u16; 13] =
    [404, 405, 410, 416, 480, 481, 482, 483, 484, 485, 489, 501, 604];

fn cap_key() -> TimerKey {
    TimerKey::call(TimerType::NotifyAnswerCap)
}

/// The subscription an `Event` value of a NOTIFY this stack sends names: its
/// package and `id`, compared byte by byte (RFC 6665 §8.2.1). The value is
/// the stack's own and ingress refuses an unreadable Event, so one the reader
/// rejects is a defect, logged, and keyed as written.
fn named(event: &str) -> (String, Option<String>) {
    match Event::parse(&SipStr::owned(event)) {
        Ok(event) => subscription_key(&event),
        Err(e) => {
            tracing::error!(event, reason = %e.reason, "DEFECT: an Event this stack states does not read");
            (event.to_string(), None)
        }
    }
}

/// The state a `Subscription-State` value reports (RFC 6665 §8.2.3).
fn reported(subscription_state: &str) -> SubscriptionState {
    let token = SubscriptionStateLine::parse(&SipStr::owned(subscription_state))
        .map(|s| s.token().to_ascii_lowercase())
        .unwrap_or_else(|_| subscription_state.trim().to_ascii_lowercase());
    match token.as_str() {
        "terminated" => SubscriptionState::Terminated,
        "active" => SubscriptionState::Active,
        _ => SubscriptionState::Pending,
    }
}

fn dialog_of<'a>(call: &'a Call, leg_id: &str, id: &DialogId) -> Option<&'a call::Dialog> {
    find_leg(call, leg_id)?.dialogs.by_tags(&id.our_tag, &id.peer_tag)
}

/// Every dialog with requests queued behind this stack's NOTIFY: its leg,
/// its tags and when its wait ends (`None`: nothing is in flight ahead of
/// them).
fn waits(call: &Call) -> Vec<(String, DialogId, Option<i64>)> {
    std::iter::once(&call.a_leg)
        .chain(call.b_legs.iter())
        .flat_map(|leg| leg.dialogs.iter().map(move |d| (leg, d)))
        .filter(|(_, d)| d.queued_behind(Behind::OwnNotify).next().is_some())
        .map(|(leg, d)| (leg.leg_id.clone(), d.id(), d.notify_wait_ends_at_ms()))
        .collect()
}

/// Whether `call` holds a request of this stack queued behind its own
/// NOTIFY: a terminating call is not over while one still has to leave.
pub(crate) fn holds_requests(call: &Call) -> bool {
    !waits(call).is_empty()
}

impl ActionExecutor<'_> {
    /// Ask for a NOTIFY on `leg_id`'s carrying dialog, on the subscription
    /// `event` names, reporting `subscription_state` with `body`: refused on a
    /// terminated subscription, queued behind this stack's NOTIFY in flight
    /// there, sent otherwise. The subscription opens with its first NOTIFY
    /// and records the state each one reports as it is asked for.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_notify(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        event: &str,
        subscription_state: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) {
        let Some(id) =
            leg_at(call, leg_id).and_then(call::helpers::carrying_dialog).map(|d| d.id())
        else {
            return;
        };
        let (package, sub_id) = named(event);
        let over = dialog_of(call, leg_id, &id)
            .and_then(|d| d.subscription(&package, sub_id.as_deref()))
            .is_some_and(Subscription::is_terminated);
        if over {
            tracing::debug!(
                call_ref = %call.call_ref,
                %leg_id,
                event,
                "NOTIFY refused: its subscription is terminated (RFC 6665 §4.2.2)"
            );
            return;
        }
        let state = reported(subscription_state);
        call::helpers::update_dialog(call, leg_id, &id, |d| {
            match d.subscriptions.iter_mut().find(|s| s.is_named(&package, sub_id.as_deref())) {
                Some(s) => s.report(state),
                None => {
                    let mut opened = Subscription::new(&package, sub_id.as_deref());
                    opened.report(state);
                    d.subscriptions.push(opened);
                }
            }
        });
        if self.waits_behind_notify(call, leg_id, &id) {
            let notify = QueuedRequest::Notify {
                event: event.to_string(),
                subscription_state: subscription_state.to_string(),
                content_type: content_type.map(str::to_string),
                body: body.to_vec(),
            };
            self.queue(call, fx, leg_id, &id, notify);
            return;
        }
        self.notify_now(call, fx, leg_id, &id, event, subscription_state, content_type, body);
    }

    /// Whether a NOTIFY or BYE of this stack asked for now on `leg_id`'s
    /// dialog `id` waits: requests are already queued behind this stack's
    /// NOTIFY there, or a NOTIFY of this stack there awaits its final, its
    /// wait not ended.
    pub(super) fn waits_behind_notify(&mut self, call: &Call, leg_id: &str, id: &DialogId) -> bool {
        dialog_of(call, leg_id, id).is_some_and(|d| {
            d.queued_behind(Behind::OwnNotify).next().is_some()
                || d.notify_wait_ends_at_ms().is_some_and(|end| self.now_ms < end)
        })
    }

    /// Queue `request` behind the NOTIFY on `leg_id`'s dialog `id`.
    pub(super) fn queue(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
        request: QueuedRequest,
    ) {
        let queued = Queued { behind: Behind::OwnNotify, request };
        call::helpers::update_dialog(call, leg_id, id, |d| d.queued.push(queued));
        self.arm_answer_cap(call, fx);
    }

    /// The NOTIFY numbered `cseq` on the subscription `event` names left on
    /// `leg_id`'s dialog `id`: what this stack asks for there next waits for
    /// its final.
    pub(super) fn notify_left(
        &mut self,
        call: &mut Call,
        leg_id: &str,
        id: &DialogId,
        event: &str,
        cseq: i64,
    ) {
        let (package, sub_id) = named(event);
        let left = NotifyInFlight { cseq, sent_at_ms: self.now_ms };
        call::helpers::update_dialog(call, leg_id, id, |d| {
            if let Some(s) =
                d.subscriptions.iter_mut().find(|s| s.is_named(&package, sub_id.as_deref()))
            {
                s.notify = Some(left);
            }
        });
    }

    /// This stack's NOTIFY numbered `cseq` on `leg_id`'s dialog `id` left
    /// again numbered `resent` ([`super::resend_overtaken`]): the requests
    /// queued behind it wait for the resend's final.
    pub(super) fn notify_resent(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
        cseq: i64,
        resent: i64,
    ) {
        let left = NotifyInFlight { cseq: resent, sent_at_ms: self.now_ms };
        call::helpers::update_dialog(call, leg_id, id, |d| {
            for s in &mut d.subscriptions {
                if s.notify.is_some_and(|n| n.cseq == cseq) {
                    s.notify = Some(left);
                }
            }
        });
        self.arm_answer_cap(call, fx);
    }

    /// This stack's NOTIFY `record`, held on `leg_id` by `holder`, drew the
    /// final `status`, or timed out (`None`): it no longer holds the queue
    /// behind it, and a final that removes the subscription or the timeout
    /// ends that subscription and drops its queued NOTIFYs (RFC 6665
    /// §4.2.2). What the queue holds next leaves.
    pub(crate) fn notify_settled(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        holder: &RecordHolder,
        record: &RequestRecord,
        status: Option<u16>,
    ) {
        let (RecordHolder::Dialog(id), DialogUsage::Subscription { event, id: sub_id }) =
            (holder, &record.usage)
        else {
            return;
        };
        if !record.is_own() || record.method != "NOTIFY" {
            return;
        }
        let ends = status.is_none_or(|s| SUBSCRIPTION_ENDING.contains(&s));
        let cseq = record.outbound_cseq;
        call::helpers::update_dialog(call, leg_id, id, |d| {
            let Some(s) = d.subscriptions.iter_mut().find(|s| s.is_named(event, sub_id.as_deref()))
            else {
                return;
            };
            if s.notify.is_some_and(|n| n.cseq == cseq) {
                s.notify = None;
            }
            if ends {
                s.state = SubscriptionState::Terminated;
                d.queued.retain(|q| match &q.request {
                    QueuedRequest::Notify { event: e, .. } => {
                        let (package, named_id) = named(e);
                        !(package == *event && named_id == *sub_id)
                    }
                    QueuedRequest::Bye { .. } => true,
                });
            }
        });
        self.release_queued(call, fx, leg_id, id);
        self.arm_answer_cap(call, fx);
    }

    /// The [`TimerType::NotifyAnswerCap`] fired: the requests whose wait ended
    /// leave as if the NOTIFY ahead of them had been answered.
    pub(crate) fn release_at_cap(&mut self, call: &mut Call, fx: &mut HandlerEffects) {
        for (leg_id, id, ends_at) in waits(call) {
            if ends_at.is_none_or(|end| end <= self.now_ms) {
                self.release_queued(call, fx, &leg_id, &id);
            }
        }
        self.arm_answer_cap(call, fx);
    }

    /// The cap stands at the earliest end of a wait, and is off while nothing
    /// is queued.
    fn arm_answer_cap(&mut self, call: &mut Call, fx: &mut HandlerEffects) {
        let ends = waits(call).into_iter().map(|(_, _, end)| end.unwrap_or(self.now_ms));
        match ends.min() {
            Some(end) => self.schedule(call, fx, cap_key(), end.saturating_sub(self.now_ms).max(0)),
            None => self.disarm(call, fx, &cap_key()),
        }
    }

    /// The requests queued behind this stack's NOTIFY on `leg_id`'s dialog
    /// `id` leave in order while nothing of this stack is in flight ahead of
    /// them: up to and including the next NOTIFY, which then awaits its final
    /// with the rest behind it.
    fn release_queued(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
    ) {
        let Some(queued) = dialog_of(call, leg_id, id).map(|d| d.queued.as_slice()) else {
            return;
        };
        // Each pass takes one request off the queue: its length bounds them.
        let passes = queued.len();
        for _ in 0..passes {
            let Some(d) = dialog_of(call, leg_id, id) else { return };
            let in_flight = d.notify_wait_ends_at_ms().is_some_and(|end| self.now_ms < end);
            if d.queued_behind(Behind::OwnNotify).next().is_none() || in_flight {
                return;
            }
            let mut next = None;
            call::helpers::update_dialog(call, leg_id, id, |d| {
                let mut rest = Vec::with_capacity(d.queued.len());
                for q in std::mem::take(&mut d.queued) {
                    if next.is_none() && q.behind == Behind::OwnNotify {
                        next = Some(q.request);
                    } else {
                        rest.push(q);
                    }
                }
                d.queued = rest;
            });
            let Some(request) = next else { return };
            self.send_queued(call, fx, leg_id, id, request);
        }
    }

    /// Send `request`, taken off the queue of `leg_id`'s dialog `id`, composed
    /// now. A BYE queued on a dialog that ended is dropped; a NOTIFY still
    /// leaves, its subscription outliving the dialog's INVITE usage (RFC 5057
    /// §5.2).
    pub(super) fn send_queued(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
        request: QueuedRequest,
    ) {
        let ended =
            dialog_of(call, leg_id, id).is_none_or(|d| matches!(d.state, DialogState::Ended(_)));
        match request {
            QueuedRequest::Notify { event, subscription_state, content_type, body } => self
                .notify_now(
                    call,
                    fx,
                    leg_id,
                    id,
                    &event,
                    &subscription_state,
                    content_type.as_deref(),
                    &body,
                ),
            QueuedRequest::Bye { .. } if ended => {}
            bye @ QueuedRequest::Bye { .. } => self.send_queued_bye(call, fx, leg_id, id, bye),
        }
    }
}
