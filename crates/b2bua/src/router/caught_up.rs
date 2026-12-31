//! What a catch-up with a backup draws (ADR-0045 item 12): each call this node
//! is primary of and that backup backs is rechecked, then what the catch-up
//! held proceeds, then each of them with an INVITE transaction to serve
//! writes once on its own queue. All of it is taken a batch per turn of the
//! router loop, so the calls of one backup hold off no other work.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use super::{flush_turn, RouterCtx};
use crate::repl::ThawFence;

/// The calls looked at per turn of the loop.
const BATCH: usize = 128;

/// The backups this node caught up with, and their calls not written yet.
#[derive(Default)]
pub(super) struct CaughtUp {
    /// The answers whose calls are not all read, one in hand and at most one
    /// more for each backup.
    answers: VecDeque<Answer>,
    calls: BTreeSet<String>,
}

/// `peer`'s answer to the catch-up `asked`.
struct Answer {
    peer: String,
    asked: u64,
    at: Stage,
}

/// How far an answer is read, and the last call its stage looked at.
enum Stage {
    /// The rechecks of calls that left are forgotten.
    Gone(Option<String>),
    /// The calls the backup backs are rechecked from now.
    Backed(Option<String>),
}

impl CaughtUp {
    /// `peer` answered the catch-up `asked`.
    pub(super) fn answered(&mut self, peer: String, asked: u64) {
        match self.answers.iter_mut().skip(1).find(|a| a.peer == peer) {
            Some(waiting) => waiting.asked = waiting.asked.max(asked),
            None => self.answers.push_back(Answer { peer, asked, at: Stage::Gone(None) }),
        }
    }

    /// Whether a batch is left.
    pub(super) fn due(&self) -> bool {
        !self.answers.is_empty() || !self.calls.is_empty()
    }

    /// Take the next batch: of the answers' calls, then of the writes they
    /// draw, queued.
    pub(super) async fn step(&mut self, ctx: &Arc<RouterCtx>) {
        if let Some((fence, answer)) = ctx.thaw.as_ref().zip(self.answers.front_mut()) {
            if answer.read(fence, &mut self.calls) {
                self.answers.pop_front();
            }
            return;
        }
        for _ in 0..BATCH {
            let Some(call_ref) = self.calls.pop_first() else { return };
            flush_turn::offer_caught_up(ctx, call_ref).await;
        }
    }
}

impl Answer {
    /// Read a batch of the answer's calls into `calls`: whether it was the
    /// last, and what the catch-up held proceeds.
    fn read(&mut self, fence: &ThawFence, calls: &mut BTreeSet<String>) -> bool {
        match &mut self.at {
            Stage::Gone(after) => match fence.forget_gone(after.as_deref(), BATCH) {
                Some(last) => *after = Some(last),
                None => self.at = Stage::Backed(None),
            },
            Stage::Backed(after) => {
                let asked = (self.peer.as_str(), self.asked);
                let backed = fence.recheck_backed(asked, after.as_deref(), BATCH);
                calls.extend(backed.calls);
                *after = backed.last;
                if after.is_none() {
                    fence.answered(&self.peer, self.asked);
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod bench;
#[cfg(test)]
mod tests;
