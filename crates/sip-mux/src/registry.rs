//! One socket's routing state: the dialogs it demuxes by Call-ID, the call
//! slots it demuxes by token, and what a finished call leaves behind — its
//! Call-IDs held back, the INVITE transactions still owed an ACK, the
//! answers a retransmitted request still draws, and the requests whose late
//! finals are absorbed.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::sync::Arc;

use sip_message::sniff;
use tokio::time::Instant;

use super::datagram::Datagram;
use super::late_answer::{HeldAnswers, LateReply};
use super::late_final::Held;
use super::late_request::HeldRequests;
use super::stats::MuxStats;
use super::{CallSlot, Delivery, Key};

/// Every map keyed by a Call-ID shares the one copy of it its endpoint's
/// keyset holds.
#[derive(Default)]
pub(crate) struct SocketRegistry {
    pub(crate) by_call_id: HashMap<Arc<str>, Delivery>,
    pub(crate) by_token: HashMap<String, CallSlot>,
    /// Each further key of a live slot, to that slot's token.
    pub(crate) aliases: HashMap<String, String>,
    /// Call-IDs released by finished calls, until their hold deadline.
    released: HashMap<Arc<str>, Instant>,
    /// The same holds in deadline order, so expiry pops only what expired.
    released_order: VecDeque<(Instant, Arc<str>)>,
    /// The INVITE an endpoint last sent on a released dialog, held with its
    /// Call-ID: a final to it is still answered (RFC 3261 §17.1.1.3,
    /// §13.2.2.4).
    released_invites: HashMap<Arc<str>, Held>,
    /// The answers a released dialog's agent sent, held with its Call-ID: a
    /// retransmission of an answered request draws its final again (RFC 3261
    /// §17.2.2).
    released_answers: HashMap<Arc<str>, HeldAnswers>,
    /// The non-INVITE requests a released dialog's agent sent, held with its
    /// Call-ID: a late final to one is absorbed (RFC 3261 §17.1.2.2).
    released_requests: HashMap<Arc<str>, HeldRequests>,
    /// The released dialogs whose agent still answers an in-dialog `OPTIONS`
    /// `200`, until their deadline (`answer_options_after_release`).
    options_ok: HashMap<Arc<str>, Instant>,
    /// The same deadlines, soonest first, so expiry pops only what expired.
    options_order: BinaryHeap<Reverse<(Instant, Arc<str>)>>,
}

/// What a released dialog leaves held: the INVITE it still owes an ACK, the
/// answers its agent sent, and the requests its agent sent.
pub(crate) struct Released {
    pub(crate) invite: Option<Held>,
    pub(crate) answers: Option<HeldAnswers>,
    pub(crate) requests: Option<HeldRequests>,
    /// Until when an in-dialog `OPTIONS` on the dialog still draws a `200`.
    pub(crate) options_until: Option<Instant>,
}

impl SocketRegistry {
    /// Drop every key an endpoint owned: its Call-IDs are held back until
    /// `deadline` (with what `held` gives for each), and it leaves its token
    /// slots (a slot goes with its last receiver; a claim that never fired is
    /// counted in `stats`).
    pub(crate) fn release_keys(
        &mut self,
        keys: Vec<Key>,
        mut held: impl FnMut(&str) -> Released,
        deadline: Instant,
        stats: &MuxStats,
    ) {
        for key in keys {
            match key {
                Key::CallId(c) => {
                    self.by_call_id.remove(&c);
                    let Released { invite, answers, requests, options_until } = held(&c);
                    if let Some(until) = options_until {
                        self.options_ok.insert(c.clone(), until);
                        self.options_order.push(Reverse((until, c.clone())));
                    }
                    if let Some(invite) = invite {
                        self.released_invites.insert(c.clone(), invite);
                    }
                    if let Some(answers) = answers {
                        self.released_answers.insert(c.clone(), answers);
                    }
                    if let Some(requests) = requests {
                        self.released_requests.insert(c.clone(), requests);
                    }
                    self.released.insert(c.clone(), deadline);
                    self.released_order.push_back((deadline, c));
                }
                Key::Token { token, owner, bind } => self.leave_slot(&token, owner, bind, stats),
            }
        }
    }

    /// Remove only the receiver `bind` made from the slot of `token` that
    /// call `owner` holds; drop the slot once its last receiver leaves. A
    /// slot of another call on the same token (bound after `owner`'s was
    /// reaped), and a slot `owner` bound again after its reap, are left whole.
    fn leave_slot(&mut self, token: &str, owner: u64, bind: u64, stats: &MuxStats) {
        let Some(slot) = self.by_token.get_mut(token).filter(|slot| slot.owner == owner) else {
            return;
        };
        let Some(pos) = slot.receivers.iter().position(|r| r.bind == bind) else {
            return;
        };
        let r = slot.receivers.remove(pos);
        if r.claim.is_some() && !r.claimed {
            stats.claim_unfired.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if slot.receivers.is_empty() {
            self.remove_slot(token);
        }
    }

    /// Remove the slot of `token` with every further key it holds.
    pub(crate) fn remove_slot(&mut self, token: &str) -> Option<CallSlot> {
        let slot = self.by_token.remove(token)?;
        for key in &slot.keys {
            self.aliases.remove(key);
        }
        Some(slot)
    }

    /// The token of the slot `key` reaches: its own, or the token of the
    /// slot holding it as a further key.
    pub(crate) fn token_of(&self, key: String) -> String {
        self.aliases.get(&key).cloned().unwrap_or(key)
    }

    /// Whether an in-dialog `OPTIONS` on the released dialog `call_id` still
    /// draws a `200` at `now`; the deadlines past `now` are dropped first.
    pub(crate) fn answers_options(&mut self, call_id: &str, now: Instant) -> bool {
        self.expire_options(now);
        self.options_ok.get(call_id).is_some_and(|deadline| *deadline > now)
    }

    /// Drop the `OPTIONS` holds whose deadline is past by `now`, soonest
    /// first, touching only those.
    fn expire_options(&mut self, now: Instant) {
        while let Some(Reverse((deadline, _))) = self.options_order.peek() {
            if *deadline > now {
                break;
            }
            let Some(Reverse((_, c))) = self.options_order.pop() else { break };
            if self.options_ok.get(&c).is_some_and(|d| *d <= now) {
                self.options_ok.remove(&c);
            }
        }
    }

    /// The `OPTIONS` holds the registry keeps: the larger of its deadline map
    /// and its deadline order.
    #[cfg(test)]
    pub(crate) fn options_held(&self) -> usize {
        self.options_ok.len().max(self.options_order.len())
    }

    /// Whether `call_id` is held back at `now`.
    pub(crate) fn is_released(&self, call_id: &str, now: Instant) -> bool {
        self.released.get(call_id).is_some_and(|deadline| *deadline > now)
    }

    /// Whether `d` is a final to a non-INVITE request the released dialog
    /// `call_id` sent, while its hold lasts at `now`.
    pub(crate) fn answers_released_request(
        &self,
        call_id: &str,
        d: &Datagram<'_>,
        now: Instant,
    ) -> bool {
        self.is_released(call_id, now)
            && self.released_requests.get(call_id).is_some_and(|r| r.answers(d))
    }

    /// The INVITE a released dialog last sent, while its hold lasts at `now`.
    pub(crate) fn released_invite(&mut self, call_id: &str, now: Instant) -> Option<&mut Held> {
        if !self.is_released(call_id, now) {
            return None;
        }
        self.released_invites.get_mut(call_id)
    }

    /// What the request `d` on the released dialog `call_id` draws at `now`:
    /// the final its agent sent to that same transaction, while the release
    /// hold lasts; else, for an in-dialog `OPTIONS` the dialog still answers,
    /// a `200`; else what the held answers say.
    pub(crate) fn released_answer(
        &mut self,
        call_id: &str,
        d: &Datagram<'_>,
        now: Instant,
    ) -> LateReply {
        let live = self.is_released(call_id, now);
        let held = match self.released_answers.get_mut(call_id) {
            Some(answers) if live => answers.on_request(d),
            _ => LateReply::NotHeld,
        };
        if matches!(held, LateReply::Reanswer(..))
            || d.id().method != Some("OPTIONS")
            || !self.answers_options(call_id, now)
        {
            return held;
        }
        match sniff::refusal(d.raw(), 200, "OK") {
            Some(ok) => LateReply::Reanswer(ok.into(), None),
            None => held,
        }
    }

    /// Drop the holds that expired by `now`, the `OPTIONS` ones included,
    /// touching only those.
    pub(crate) fn expire_released(&mut self, now: Instant) {
        self.expire_options(now);
        while let Some((deadline, _)) = self.released_order.front() {
            if *deadline > now {
                break;
            }
            let (_, call_id) = self.released_order.pop_front().expect("front exists");
            if self.released.get(&call_id).is_some_and(|d| *d <= now) {
                self.released.remove(&call_id);
                self.released_invites.remove(&call_id);
                self.released_answers.remove(&call_id);
                self.released_requests.remove(&call_id);
            }
        }
    }
}
