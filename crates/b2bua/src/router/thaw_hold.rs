//! The router's side of the thaw fence ([`crate::repl::ThawFence`], ADR-0045
//! item 12): an event the loop takes for a call this node is the primary of,
//! while the call's backup catches up, is held off the call's queue, behind
//! those of its call held before. What a replication command offers a call (a
//! meeting, a reconcile, a drop) is never held: it reaches the call ahead of
//! them.
//!
//! No call's events cost another's. Once the backup's catch-up holds nothing,
//! its calls give their events back in turn, one each, a bounded number per
//! turn of the loop ([`FREED_PER_TURN`]); an event of a call that has some
//! left goes behind them. A call that fills its share ([`CALL_HELD_MAX`]) moves: its
//! held events, then its later ones, go to its own queue, whose bounds and
//! refusals are theirs, and its turn waits at the commit for the backup. That
//! turn has a permit of the dispatcher, so few calls move at a time
//! ([`moves_at_once`]). Past them a full call keeps what no peer sends again,
//! and what its queue would refuse for want of room is refused.

use std::collections::{HashMap, HashSet, VecDeque};

use b2bua_sdk::event::CallEvent;

use super::ingress::class_of;
use super::owed::OwedAnswer;
use super::resolve::resolve;
use super::txn_event::Arrival;
use super::RouterCtx;
use crate::dispatch::{Discard, DispatchClass, Room};
use crate::repl::ThawFence;

/// The events of one call held before it moves: its queue has room for them.
const CALL_HELD_MAX: usize = 32;

/// The freed events the loop takes per turn.
pub(super) const FREED_PER_TURN: usize = 64;

/// The dispatcher's permits per call that may move.
const PERMITS_PER_MOVE: usize = 8;

/// The calls moved at once on a dispatcher of `permits`.
fn moves_at_once(permits: usize) -> usize {
    (permits / PERMITS_PER_MOVE).max(1)
}

/// A call's events held, oldest first.
struct Held {
    backup: String,
    moves: bool,
    events: VecDeque<(CallEvent, Arrival)>,
}

/// Where the next event of a call goes.
#[derive(Debug, PartialEq, Eq)]
enum Place {
    /// To the call's queue.
    Queue,
    /// Behind the call's held events.
    Held,
    /// The call's share is full and no other call may move.
    Full,
}

/// An event refused for want of room, the call and the event's class.
pub(super) struct Refused {
    call_ref: String,
    class: DispatchClass,
}

impl Refused {
    /// Pay what `event` is owed, as its call's full queue does.
    pub(super) async fn answer(self, ctx: &RouterCtx, event: &CallEvent) {
        let (why, row) = (Discard::QueueFull, self.class.row());
        ctx.metrics.bump_queue_drop();
        OwedAnswer::on(ctx, &self.call_ref).render(event, why, row.owed(why), false).await;
    }
}

/// The events held. A call held is in `by_backup` or in `moving`, once.
#[derive(Default)]
pub(super) struct ThawHold {
    held: HashMap<String, Held>,
    /// The calls that wait for each backup, the next to give an event first.
    by_backup: HashMap<String, VecDeque<String>>,
    /// The calls whose held events go to their queue now.
    moving: VecDeque<String>,
    /// The calls whose events go to their queue while the backup catches up.
    moved: HashMap<String, HashSet<String>>,
}

impl ThawHold {
    /// Leave `event` where it is when the loop takes it in now, or refuses it,
    /// or take it when it is held.
    pub(super) fn take(
        &mut self,
        ctx: &RouterCtx,
        event: &mut Option<CallEvent>,
        arrival: &Arrival,
    ) -> Option<Refused> {
        let fence = ctx.thaw.as_ref()?;
        if self.held.is_empty() && !fence.catching_up() {
            self.moved.clear();
            return None;
        }
        let of = event.as_ref()?;
        let call_ref = resolve(ctx, of, arrival.sent_for()).call_ref?;
        match self.place(fence, &call_ref, moves_at_once(ctx.config.event_dispatch_concurrency)) {
            Place::Queue => return None,
            Place::Held => {}
            Place::Full => {
                let class = class_of(ctx, of, arrival.matched_client_txn, || true, false)?;
                if class.row().room == Room::Bounded {
                    return Some(Refused { call_ref, class });
                }
            }
        }
        let held = self.held.get_mut(&call_ref)?;
        held.events.push_back((event.take()?, arrival.clone()));
        None
    }

    /// Where the next event of `call_ref` goes while `fence` stands as it
    /// does, `moves` calls moved at most.
    fn place(&mut self, fence: &ThawFence, call_ref: &str, moves: usize) -> Place {
        self.moved.retain(|backup, _| fence.holds_for(backup));
        let Some(held) = self.held.get_mut(call_ref) else {
            let Some(backup) = fence.holding(call_ref) else { return Place::Queue };
            if self.moved.get(&backup).is_some_and(|moved| moved.contains(call_ref)) {
                return Place::Queue;
            }
            self.by_backup.entry(backup.clone()).or_default().push_back(call_ref.to_string());
            let held = Held { backup, moves: false, events: VecDeque::new() };
            self.held.insert(call_ref.to_string(), held);
            return Place::Held;
        };
        let has_room = held.events.len() < CALL_HELD_MAX;
        if has_room || held.moves || !fence.holds_for(&held.backup) {
            return Place::Held;
        }
        if self.moved.values().map(HashSet::len).sum::<usize>() + self.moving.len() >= moves {
            return Place::Full;
        }
        held.moves = true;
        if let Some(waiting) = self.by_backup.get_mut(&held.backup) {
            waiting.retain(|waits| waits != call_ref);
        }
        self.moving.push_back(call_ref.to_string());
        Place::Held
    }

    /// The next held event its call's queue takes: one of a call that moves,
    /// or of the next call whose backup's catch-up holds nothing now.
    pub(super) fn next_free(&mut self, fence: &ThawFence) -> Option<(CallEvent, Arrival)> {
        if let Some(call_ref) = self.moving.pop_front() {
            let (event, left) = self.first_of(&call_ref)?;
            match left {
                None => self.moving.push_front(call_ref),
                Some(backup) => {
                    self.moved.entry(backup).or_default().insert(call_ref);
                }
            }
            return Some(event);
        }
        let backup = self.by_backup.keys().find(|backup| !fence.holds_for(backup))?.clone();
        let waiting = self.by_backup.get_mut(&backup)?;
        let next = waiting.pop_front();
        if waiting.is_empty() {
            self.by_backup.remove(&backup);
        }
        let call_ref = next?;
        let (event, left) = self.first_of(&call_ref)?;
        if left.is_none() {
            self.by_backup.entry(backup).or_default().push_back(call_ref);
        }
        Some(event)
    }

    /// The oldest event held of `call_ref`, with the call's backup when it was
    /// the last one.
    fn first_of(&mut self, call_ref: &str) -> Option<((CallEvent, Arrival), Option<String>)> {
        let held = self.held.get_mut(call_ref)?;
        let first = held.events.pop_front();
        let left = if held.events.is_empty() { self.held.remove(call_ref) } else { None };
        Some((first?, left.map(|held| held.backup)))
    }

    /// Resolves once held events may be free: at once while some are, else as
    /// the fence changes or its first catch-up bound passes; pending while
    /// none is held.
    pub(super) async fn due(&self, ctx: &RouterCtx) {
        let (Some(fence), false) = (&ctx.thaw, self.held.is_empty()) else {
            return std::future::pending().await;
        };
        let changed = fence.changed();
        if !self.moving.is_empty() || self.by_backup.keys().any(|backup| !fence.holds_for(backup)) {
            return;
        }
        if let Some(bound) = fence.next_bound() {
            tokio::select! {
                () = changed => {}
                () = tokio::time::sleep_until(bound) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
