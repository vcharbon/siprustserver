//! The ACKs of our 2xx the system sends beyond those its copies owe, each accounted for: a
//! copy that crossed the first ACK, a re-ACK the capture held, and one our own side repeated
//! on another leg (RFC 3261 §13.2.2.4) that the system relays.

use pivot_schema::bundle::LadderSide;

use super::{Repeats, StepLadder, TWO_HOPS};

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

    /// Whether the ACKs the system sent beyond `owed` are those our side repeated on
    /// another leg, relayed: one for one, each after the one it relays. The ACK repeated is
    /// the last our side sent on that leg before the system's first.
    pub(super) fn relayed_our_reacks(&self, ack: &StepLadder, owed: u32) -> bool {
        let to_our_2xx = self.paired_sent_final(ack).is_some_and(StepLadder::is_2xx);
        if ack.side != LadderSide::Expect || !to_our_2xx || ack.observed <= owed {
            return false;
        }
        let mut arrivals = ack.repeats_us.iter();
        let relayed = self.reacks.iter().filter(|reack| {
            self.may_be_relayed_as(reack, ack) && arrivals.any(|&at_us| at_us > reack.at_us)
        });
        ack.observed <= owed + relayed.count() as u32
    }

    fn may_be_relayed_as(&self, reack: &Reack, ack: &StepLadder) -> bool {
        let before = |sent: &&StepLadder| {
            sent.leg == reack.leg
                && sent.side == LadderSide::Send
                && sent.draws_its_count()
                && sent.claimed_us <= ack.claimed_us
        };
        let last = self.ladders.iter().filter(before).max_by_key(|sent| sent.claimed_us);
        reack.leg != ack.leg && last.is_some_and(|sent| sent.step == reack.step)
    }
}
