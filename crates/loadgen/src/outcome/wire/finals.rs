//! Which finals fail a side's in-dialog requests: a non-2xx unless the
//! request was in flight as a BYE ended its dialog (or, for a 487, the leg
//! it was relayed toward), or, for a 481 or a 487, crossed the non-2xx final to
//! the side's initial INVITE that ended its early dialogs, a retry the final
//! asked for superseded it, or the call's losses explain it (a 481 or a 500,
//! ADR-0071); and what is left unanswered.

use std::collections::HashMap;

use rfc_rules::loss::unanswered_as_the_dialog_ended;
use sip_message::header::retry_after_seconds;
use sip_message::sip_str::SipStr;
use sip_message::sniff::header_values;

use super::losses::{Answer, SentRequest};
use super::WireFailure;

mod held;

/// RFC 3261 T2: how far apart a 487 and the BYE that ended its dialog arrive
/// at most when the request was pending as the dialog ended.
const T2_MS: i64 = crate::timers::T2.as_millis() as i64;

/// RFC 3261 64·T1 (Timer F): how long a non-INVITE client transaction waits
/// for its final at most.
const TXN_LIFETIME_MS: i64 = crate::timers::T1_64.as_millis() as i64;

/// One BYE that left the side (`sent`) or reached it, first seen at `at_ms`.
#[derive(Debug, Clone, PartialEq)]
struct Bye {
    sent: bool,
    cseq: u32,
    at_ms: i64,
}

/// A side's in-dialog request, by its dialog's To-tag, CSeq number and method:
/// forked early dialogs number apart (RFC 3261 §12.2.1.1), so one number may
/// name a request on each.
pub(crate) type PendingKey = (String, u32, String);

/// A side's in-dialog requests awaiting a final, by [`PendingKey`].
pub(crate) type Pending = HashMap<PendingKey, Awaiting>;

/// An in-dialog request awaiting its final: its method, when its first copy
/// was sent, that copy's place in the call's loss-fact store, and its body's
/// digest ([`WireFailure::body`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Awaiting {
    pub(crate) method: String,
    pub(crate) sent_at: i64,
    pub(crate) placed: u64,
    /// A non-2xx final to the side's initial INVITE reached the caller, lost
    /// on its way or not, or left the leg while the request awaited its final,
    /// or the caller sent the request before she ACKed the one that had come:
    /// the early dialog it was sent on ended as the two crossed (RFC 3261
    /// §12.1.2).
    pub(crate) setup_refused: bool,
    pub(crate) body: Option<u64>,
    /// When the loss model dropped each copy of the 2xx to this re-INVITE on
    /// its way to the side, in order.
    pub(crate) lost_2xx_ms: Vec<i64>,
}

/// The [`PendingKey`] of the request or response of identity `id`.
pub(crate) fn pending_key(id: &sip_message::sniff::Identity<'_>) -> Option<PendingKey> {
    let tag = id.to_tag.unwrap_or_default().to_string();
    Some((tag, id.cseq?, id.cseq_method?.to_string()))
}

/// The loss model dropped, at `now`, a copy of the 2xx `id` on its way to the
/// side: noted on the re-INVITE of `pending` it answers
/// ([`Awaiting::lost_2xx_ms`]).
pub(super) fn note_lost_2xx(
    pending: &mut Pending,
    id: &sip_message::sniff::Identity<'_>,
    now: i64,
) {
    let answers_invite = id.cseq_method == Some("INVITE");
    if !answers_invite || !id.status.is_some_and(|s| (200..300).contains(&s)) {
        return;
    }
    if let Some(awaiting) = pending_key(id).and_then(|key| pending.get_mut(&key)) {
        awaiting.lost_2xx_ms.push(now);
    }
}

/// A non-2xx final to the side's initial INVITE reached the caller or left
/// the leg: each request of `pending` awaits its final on an early dialog
/// that final ended ([`Awaiting::setup_refused`]).
pub(super) fn mark_setup_refused(pending: &mut Pending) {
    for awaiting in pending.values_mut() {
        awaiting.setup_refused = true;
    }
}

/// One of a side's in-dialog requests, as its final judges it.
pub(super) struct Request<'a> {
    pub(super) method: &'a str,
    pub(super) cseq: u32,
    pub(super) sent_at: i64,
    /// Its first copy's place in the call's loss-fact store.
    pub(super) placed: u64,
    /// The side's setup was refused while it awaited its final
    /// ([`Awaiting::setup_refused`]).
    pub(super) setup_refused: bool,
    /// Its body's digest.
    pub(super) body: Option<u64>,
}

impl<'a> Request<'a> {
    /// The request numbered `cseq` that `awaiting` states.
    pub(super) fn awaited(cseq: u32, awaiting: &'a Awaiting) -> Self {
        let Awaiting { method, sent_at, placed, setup_refused, body, lost_2xx_ms: _ } = awaiting;
        let (sent_at, placed, setup_refused, body) = (*sent_at, *placed, *setup_refused, *body);
        Request { method, cseq, sent_at, placed, setup_refused, body }
    }
}

impl Request<'_> {
    /// Whether `bye` is another BYE than this request itself.
    fn other_than(&self, bye: &Bye) -> bool {
        !(self.method == "BYE" && bye.sent && bye.cseq == self.cseq)
    }
}

/// A BYE that first left or reached another side of the call, ending the leg
/// toward which the system under test relays the side's requests.
#[derive(Debug, Clone, PartialEq)]
struct OtherBye {
    at_ms: i64,
    /// The latest of each method's in-dialog requests that side had been
    /// sent when the BYE came.
    took: Vec<Took>,
}

/// The latest first copy of the in-dialog requests of `method` a side was
/// sent (ACK and CANCEL aside), delivered or dropped by the loss model on its
/// way to it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Took {
    method: String,
    at_ms: i64,
}

/// The in-dialog requests of one method a side was sent: the latest first
/// copy, and the CSeq number and arrival of each first copy of the last
/// 64·T1, a later copy of which is a retransmission (a client transaction
/// re-sends until Timer B, RFC 3261 §17.1.1.2, or Timer F, §17.1.2.2,
/// fires).
#[derive(Debug, Clone, PartialEq)]
struct Taken {
    latest: Took,
    recent: Vec<(u32, i64)>,
}

/// What a side's in-dialog finals are judged against: the requests it sent
/// while another awaited its final, the BYEs that left or reached it or
/// another side of the call, its refusals a retry may supersede, and its
/// 487s a BYE arriving soon after may still excuse.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Finals {
    /// The in-dialog requests the side sent while another of its requests
    /// awaited a final, on a call whose loss model loses copies, until none
    /// does or 64·T1 passed: those a refused request's 500 may have arrived
    /// behind.
    overtakers: Vec<SentRequest>,
    byes: Vec<Bye>,
    /// The BYEs of other sides of the call, each dropped once T2 old as the
    /// next one comes: those a 487 the side takes may still answer a request
    /// pending as they ended.
    other_byes: Vec<OtherBye>,
    /// The in-dialog requests the side was sent, by method.
    took: Vec<Taken>,
    /// A 491, or a 500 with a Retry-After, to a re-INVITE or UPDATE, with the
    /// refused CSeq number: the side's next request of that method numbered
    /// above it retries it (RFC 3261 §14.1).
    retriable: Vec<(WireFailure, u32)>,
    /// The 487 failures, with when their request was sent, each dropped once
    /// T2 old as the next 487 or BYE comes: those a BYE coming now may still
    /// excuse.
    terminated: Vec<(WireFailure, i64)>,
}

impl Finals {
    /// A BYE left the side (`sent`) or reached it at `now`: the 487 failures
    /// of `failures` that arrived at most T2 before it answered requests
    /// pending as it ended the dialog (RFC 3261 §15.1.2), and go. Returns
    /// whether this BYE is new to the side (not a retransmission).
    pub(super) fn bye(
        &mut self,
        failures: &mut Vec<WireFailure>,
        sent: bool,
        cseq: u32,
        now: i64,
    ) -> bool {
        let new = !self.byes.iter().any(|b| b.sent == sent && b.cseq == cseq);
        if new {
            self.byes.push(Bye { sent, cseq, at_ms: now });
        }
        Self::forget_ended(&mut self.terminated, failures, now, |_, _| true);
        new
    }

    /// A non-2xx final to the side's initial INVITE reached or left it at
    /// `now`: the 487 failures of `failures` that arrived at most T2 before it
    /// answered requests pending on the early dialogs it ended, and go.
    pub(super) fn setup_refused(&mut self, failures: &mut Vec<WireFailure>, now: i64) {
        Self::forget_ended(&mut self.terminated, failures, now, |_, _| true);
    }

    /// The side was sent a copy of the in-dialog request `method` `cseq` at
    /// `now`, delivered or dropped on its way: its first copy unless that
    /// number's first copy came within 64·T1.
    pub(super) fn took(&mut self, method: &str, cseq: u32, now: i64) {
        let Some(taken) = self.took.iter_mut().find(|t| t.latest.method == method) else {
            let latest = Took { method: method.to_string(), at_ms: now };
            self.took.push(Taken { latest, recent: vec![(cseq, now)] });
            return;
        };
        taken.recent.retain(|(_, at)| now - at <= TXN_LIFETIME_MS);
        if !taken.recent.iter().any(|(number, _)| *number == cseq) {
            taken.recent.push((cseq, now));
            taken.latest.at_ms = now;
        }
    }

    /// The latest first copy of each method's in-dialog requests the side
    /// was sent so far.
    pub(super) fn requests_taken(&self) -> Vec<Took> {
        self.took.iter().map(|t| t.latest.clone()).collect()
    }

    /// A BYE first left or reached another side of the call at `now`, that
    /// side having been sent `took`: the side's 487 failures that arrived at
    /// most T2 before it answered requests relayed toward the leg it ended,
    /// and go.
    pub(super) fn other_bye(&mut self, failures: &mut Vec<WireFailure>, took: Vec<Took>, now: i64) {
        let relayed = |failure: &WireFailure, sent_at: i64| {
            took.iter().any(|t| t.method == failure.method && t.at_ms >= sent_at)
        };
        Self::forget_ended(&mut self.terminated, failures, now, relayed);
        self.other_byes.retain(|b| now - b.at_ms <= T2_MS);
        self.other_byes.push(OtherBye { at_ms: now, took });
    }

    /// Forget the 487 failures of `terminated` and `failures` a BYE at `now`
    /// excuses: sent before it, arrived at most T2 before it, and `relayed`
    /// toward the dialog it ended. One that arrived more than T2 before it
    /// leaves `terminated`: no later BYE excuses it.
    fn forget_ended(
        terminated: &mut Vec<(WireFailure, i64)>,
        failures: &mut Vec<WireFailure>,
        now: i64,
        relayed: impl Fn(&WireFailure, i64) -> bool,
    ) {
        terminated.retain(|(failure, sent_at)| {
            let near = now - failure.at_ms <= T2_MS;
            let ended = near && now >= *sent_at && relayed(failure, *sent_at);
            if ended {
                forget(failures, failure);
            }
            near && !ended
        });
    }

    /// The side sent an in-dialog request `method` `cseq` at `now`: the
    /// refusals of `failures` it retries go, the retry's own final judging
    /// it. `overtaker` is the request when another of the side's requests
    /// awaits its final. An overtaker sent more than 64·T1 ago goes: it was
    /// sent after the first copy of any request it may overtake (its CSeq is
    /// higher), and a non-INVITE request awaits its final 64·T1 at most
    /// (RFC 3261 §17.1.2.2, Timer F).
    pub(super) fn sent(
        &mut self,
        failures: &mut Vec<WireFailure>,
        (method, cseq): (&str, u32),
        overtaker: Option<SentRequest>,
        now: i64,
    ) {
        self.overtakers.retain(|o| now - o.sent_at <= TXN_LIFETIME_MS);
        self.overtakers.extend(overtaker);
        self.retriable.retain(|(refusal, refused)| {
            let retried = refusal.method == method && cseq > *refused;
            if retried {
                forget(failures, refusal);
            }
            !retried
        });
    }

    /// None of the side's requests awaits a final: no later refusal arrives
    /// behind the requests it sent so far.
    pub(super) fn settled(&mut self) {
        self.overtakers = Vec::new();
    }

    /// The final `answer` to the side's request `req` arrived at `now`: a
    /// failure joins `failures` unless a BYE other than the request ended its
    /// dialog first or a non-2xx final to the side's initial INVITE ended it
    /// while `req` awaited its final (a 481 or a 487, RFC 3261 §12.1.2,
    /// §12.2.2), a BYE on its dialog, or on another side of the call that was
    /// sent a request of its method after it, came within T2 of it after it
    /// was sent (a 487, §15.1.2), or the
    /// call's losses explain it: a 481 behind a lost BYE of the peer
    /// ([`Answer::on_an_ended_dialog`]), a 500 behind a higher CSeq
    /// ([`Answer::out_of_order`]). Returns whether it failed.
    pub(super) fn judge(
        &mut self,
        failures: &mut Vec<WireFailure>,
        req: &Request<'_>,
        answer: &Answer<'_>,
        now: i64,
    ) -> bool {
        let code = answer.code;
        let fails = match code {
            ..300 => false,
            481 => {
                !req.setup_refused
                    && !self.byes.iter().any(|b| req.other_than(b))
                    && !answer.on_an_ended_dialog(req.placed)
            }
            487 => {
                let ended_near = |at: i64| at >= req.sent_at && now - at <= T2_MS;
                let own = self.byes.iter().any(|b| req.other_than(b) && ended_near(b.at_ms));
                let relayed = |b: &OtherBye| {
                    b.took.iter().any(|t| t.method == req.method && t.at_ms >= req.sent_at)
                };
                !req.setup_refused
                    && !own
                    && !self.other_byes.iter().any(|b| ended_near(b.at_ms) && relayed(b))
            }
            500 => !answer.out_of_order(&self.overtakers),
            _ => true,
        };
        if !fails {
            return false;
        }
        let (method, placed) = (req.method.to_string(), answer.failed(req.placed));
        let body = req.body;
        let failure = WireFailure { at_ms: now, method, code: Some(code), placed, body };
        if code == 487 {
            self.terminated.retain(|(earlier, _)| now - earlier.at_ms <= T2_MS);
            self.terminated.push((failure.clone(), req.sent_at));
        }
        if retriable(req.method, code, answer.d.raw()) {
            self.retriable.push((failure.clone(), req.cseq));
        }
        failures.push(failure);
        true
    }
}

/// Whether the refusal `code` (`raw`) of a `method` request asks its sender
/// to retry it: a 491 to a re-INVITE or UPDATE, or a 500 carrying a
/// Retry-After (RFC 3261 §14.1).
fn retriable(method: &str, code: u16, raw: &[u8]) -> bool {
    let retry_after = || {
        retry_after_seconds(header_values(raw, "Retry-After").into_iter().map(SipStr::from))
            .is_some()
    };
    matches!(method, "INVITE" | "UPDATE") && (code == 491 || code == 500 && retry_after())
}

/// Remove one failure equal to `failure` from `failures`.
fn forget(failures: &mut Vec<WireFailure>, failure: &WireFailure) {
    if let Some(i) = failures.iter().position(|f| f == failure) {
        failures.remove(i);
    }
}

/// After the seal, the final `answer` to the request `key` names: a request
/// other than a BYE that `pending` still holds is settled, a non-2xx one
/// judged by `finals` ([`Finals::judge`]). A late 481 is that request's
/// failure only: the call's ending stays as the seal left it, never `cut`.
pub(super) fn settle_pending(
    (pending, failures, finals): (&mut Pending, &mut Vec<WireFailure>, &mut Finals),
    key: PendingKey,
    answer: &Answer<'_>,
    now: i64,
) {
    if answer.code < 200 || key.2 == "BYE" {
        return;
    }
    if let Some(awaiting) = pending.remove(&key) {
        finals.judge(failures, &Request::awaited(key.1, &awaiting), answer, now);
    }
    if pending.is_empty() {
        finals.settled();
    }
}

/// The requests of `pending` other than a BYE, as failures without a code,
/// in the order they were sent; a re-INVITE a BYE of `finals` left without
/// its lost 2xx is none ([`unanswered_as_the_dialog_ended`]).
pub(super) fn unanswered(pending: &Pending, finals: &Finals) -> Vec<WireFailure> {
    let explained = |a: &Awaiting| {
        let told = |b: &Bye| unanswered_as_the_dialog_ended(&a.lost_2xx_ms, b.at_ms);
        finals.byes.iter().any(|b| told(b).excuses())
    };
    let mut left: Vec<WireFailure> = pending
        .values()
        .filter(|a| a.method != "BYE" && !explained(a))
        .map(|a| WireFailure {
            at_ms: a.sent_at,
            method: a.method.clone(),
            code: None,
            placed: None,
            body: a.body,
        })
        .collect();
    left.sort_by_key(|f| f.at_ms);
    left
}

#[cfg(test)]
#[path = "finals_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "finals_setup_tests.rs"]
mod setup_tests;

#[cfg(test)]
#[path = "finals_took_tests.rs"]
mod took_tests;

#[cfg(test)]
#[path = "finals_body_tests.rs"]
mod body_tests;

#[cfg(test)]
#[path = "finals_lost_answer_tests.rs"]
mod lost_answer_tests;
