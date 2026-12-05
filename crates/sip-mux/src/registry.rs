//! One socket's routing state: the dialogs it demuxes by Call-ID, the call
//! slots it demuxes by token, and what a finished call leaves behind — its
//! Call-IDs held back, the INVITE transactions still owed an ACK, and the
//! answers a retransmitted request still draws.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use tokio::time::Instant;

use super::datagram::Datagram;
use super::late_answer::{HeldAnswers, LateReply};
use super::late_final::Held;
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
}

impl SocketRegistry {
    /// Drop every key an endpoint owned: its Call-IDs are held back until
    /// `deadline` (with what `held` gives for each: the INVITE it still owes an
    /// ACK, the answers its agent sent), and it leaves its token slots (a slot
    /// goes with its last receiver; a claim that never fired is counted in
    /// `stats`).
    pub(crate) fn release_keys(
        &mut self,
        keys: Vec<Key>,
        mut held: impl FnMut(&str) -> (Option<Held>, Option<HeldAnswers>),
        deadline: Instant,
        stats: &MuxStats,
    ) {
        for key in keys {
            match key {
                Key::CallId(c) => {
                    self.by_call_id.remove(&c);
                    let (invite, answers) = held(&c);
                    if let Some(invite) = invite {
                        self.released_invites.insert(c.clone(), invite);
                    }
                    if let Some(answers) = answers {
                        self.released_answers.insert(c.clone(), answers);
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

    /// Whether `call_id` is held back at `now`.
    pub(crate) fn is_released(&self, call_id: &str, now: Instant) -> bool {
        self.released.get(call_id).is_some_and(|deadline| *deadline > now)
    }

    /// The INVITE a released dialog last sent, while its hold lasts at `now`.
    pub(crate) fn released_invite(&mut self, call_id: &str, now: Instant) -> Option<&mut Held> {
        if !self.is_released(call_id, now) {
            return None;
        }
        self.released_invites.get_mut(call_id)
    }

    /// What the request `d` on the released dialog `call_id` draws from its
    /// held answers, while its hold lasts at `now`.
    pub(crate) fn released_answer(
        &mut self,
        call_id: &str,
        d: &Datagram<'_>,
        now: Instant,
    ) -> LateReply {
        let live = self.is_released(call_id, now);
        match self.released_answers.get_mut(call_id) {
            Some(answers) if live => answers.on_request(d),
            _ => LateReply::NotHeld,
        }
    }

    /// Drop the holds that expired by `now`, touching only those.
    pub(crate) fn expire_released(&mut self, now: Instant) {
        while let Some((deadline, _)) = self.released_order.front() {
            if *deadline > now {
                break;
            }
            let (_, call_id) = self.released_order.pop_front().expect("front exists");
            if self.released.get(&call_id).is_some_and(|d| *d <= now) {
                self.released.remove(&call_id);
                self.released_invites.remove(&call_id);
                self.released_answers.remove(&call_id);
            }
        }
    }
}
