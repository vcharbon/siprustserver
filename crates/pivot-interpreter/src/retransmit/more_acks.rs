//! The ACKs of our 2xx the system sends beyond those its copies owe, each accounted for: a
//! copy that crossed the first ACK, a re-ACK the capture held, and one our own side repeated
//! on another leg (RFC 3261 §13.2.2.4) that the system relays.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use pivot_schema::bundle::LadderSide;

use super::{Repeats, StepLadder, TWO_HOPS};

/// The longest a system that relays an ACK holds it: it passes each on as it comes, and this
/// bound, no RFC's, leaves room for a loaded host.
const RELAYED_WITHIN: Duration = Duration::from_secs(1);

/// One more copy of an ACK, sent for a copy of its 2xx.
#[derive(Debug)]
pub(super) struct Reack {
    step: String,
    leg: String,
    at_us: u64,
}

impl Repeats {
    /// Whether the SUT's ACK ladder `ack` re-ACKed the copies of our 2xx that
    /// crossed its first ACK: one more ACK than [`StepLadder::copies_past`]
    /// owes per copy we sent inside [`TWO_HOPS`] before that ACK reached us,
    /// which may have reached the SUT before or after its ACK left.
    pub(super) fn acked_crossing_copies(&self, ack: &StepLadder, owed: u32) -> bool {
        if ack.side != LadderSide::Expect || !ack.draws_its_count() || ack.observed <= owed {
            return false;
        }
        ack.observed <= owed + self.crossing_copies(ack)
    }

    /// How many copies of our 2xx went out inside [`TWO_HOPS`] before the SUT's first ACK of
    /// it, `ack`, reached us.
    pub(super) fn crossing_copies(&self, ack: &StepLadder) -> u32 {
        let Some(sent) = self.paired_sent_final(ack) else { return 0 };
        let from_us = ack.claimed_us.saturating_sub(TWO_HOPS.as_micros() as u64);
        let crossing = sent.repeats_us.iter().filter(|&&at| at > from_us && at <= ack.claimed_us);
        crossing.count() as u32
    }

    /// Whether the SUT's ACK ladder `ack` to our 2xx re-ACKed past what our
    /// copies owe only as often as the capture declares: a relaying system
    /// repeats byte-identically the re-ACK its other leg took (RFC 3261
    /// §13.2.2.4 there), the capture's own repeat reproduced. A shortfall
    /// against what our copies owe is never forgiven this way.
    pub(super) fn reproduced_captured_reacks(&self, ack: &StepLadder, owed: u32) -> bool {
        ack.side == LadderSide::Expect
            && ack.draws_its_count()
            && self.paired_sent_final(ack).is_some_and(|sent| !sent.sent_once)
            && ack.observed > owed
            && ack.observed <= ack.declared
    }

    /// Our side sent the ACK of `step` once more on `leg`, for a copy of the 2xx it took.
    pub fn reacked(&mut self, step: &str, leg: &str, at_us: u64) {
        self.reacks.push(Reack { step: step.to_string(), leg: leg.to_string(), at_us });
    }

    /// The ACK ladders, by their place, whose every ACK beyond those owed is one our side
    /// repeated on another leg, relayed. A repeated ACK is spent on the first ACK that may
    /// relay it over all legs, and those of one ACK on one ladder.
    pub(super) fn relaying_our_reacks(&self, run_end_us: u64) -> BTreeSet<usize> {
        let mut beyond: BTreeMap<usize, u32> = (0..self.ladders.len())
            .filter_map(|i| Some((i, self.beyond_owed(i, run_end_us)?)))
            .collect();
        let mut arrivals: Vec<(u64, usize)> = beyond
            .keys()
            .flat_map(|&i| self.ladders[i].repeats_us.iter().map(move |&at_us| (at_us, i)))
            .collect();
        arrivals.sort_unstable();
        let mut unspent: Vec<&Reack> = self.reacks.iter().collect();
        let mut relayed_by: BTreeMap<&str, usize> = BTreeMap::new();
        for (at_us, i) in arrivals {
            let Some(left) = beyond.get_mut(&i).filter(|left| **left > 0) else { continue };
            let relays = |reack: &&Reack| {
                reack.may_arrive_at(at_us)
                    && relayed_by.get(reack.step.as_str()).is_none_or(|by| *by == i)
                    && self.may_relay(reack, &self.ladders[i])
            };
            if let Some(place) = unspent.iter().position(relays) {
                relayed_by.insert(&unspent.remove(place).step, i);
                *left -= 1;
            }
        }
        beyond.into_iter().filter(|(_, left)| *left == 0).map(|(i, _)| i).collect()
    }

    /// How many more ACKs of our 2xx the system sent on ladder `i` than its copies owe or
    /// may have drawn; `None` where no more, or where it is no such ladder.
    fn beyond_owed(&self, i: usize, run_end_us: u64) -> Option<u32> {
        let ack = self.ladders.get(i)?;
        let is_of_our_2xx = ack.side == LadderSide::Expect
            && ack.draws_its_count()
            && self.paired_sent_final(ack).is_some_and(StepLadder::is_2xx);
        let owed = self.owed(i, run_end_us).filter(|_| is_of_our_2xx)?;
        let beyond = ack.observed.checked_sub(owed + self.crossing_copies(ack))?;
        Some(beyond).filter(|beyond| *beyond > 0)
    }

    /// Whether the transaction of `ack` is one that relays the ACK `reack` repeats: that ACK
    /// is the last our side sent on its leg before the system's `ack`, itself the first the
    /// system sent on its own leg since.
    fn may_relay(&self, reack: &Reack, ack: &StepLadder) -> bool {
        let acks = |leg: &str, side: LadderSide| {
            let leg = leg.to_string();
            let before = move |sent: &&StepLadder| {
                sent.leg == leg
                    && sent.side == side
                    && sent.draws_its_count()
                    && sent.claimed_us <= ack.claimed_us
            };
            self.ladders.iter().filter(before)
        };
        let ours = acks(&reack.leg, LadderSide::Send).max_by_key(|sent| sent.claimed_us);
        let Some(ours) = ours.filter(|sent| sent.step == reack.step) else { return false };
        let since = acks(&ack.leg, LadderSide::Expect)
            .filter(|taken| taken.claimed_us >= ours.claimed_us)
            .count();
        reack.leg != ack.leg && since == 1
    }
}

impl Reack {
    /// Whether an ACK that arrives at `at_us` may be this one, relayed.
    fn may_arrive_at(&self, at_us: u64) -> bool {
        let after = at_us.checked_sub(self.at_us);
        after.is_some_and(|after| after > 0 && after <= RELAYED_WITHIN.as_micros() as u64)
    }
}
