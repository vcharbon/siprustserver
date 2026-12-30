//! The bounds of a link, all of them settings of whoever holds an end.

use std::time::Duration;

use crate::stream::{StreamLimits, TcpStreams};

/// The bounds of each connection of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkLimits {
    /// The longest message, in bytes: what a peer may send and what the link states of
    /// it ([`STATED`](Self::STATED) at most).
    pub max_message: usize,
    /// The messages that wait to be taken, per outside address. Past them the end stops
    /// reading, so the other has no more room and refuses at once what it is given.
    pub max_queued: usize,
    /// The most bytes that wait to be written: those of every customer together, for as
    /// long as a dead node is not known to be. A message past them is refused, and the
    /// connection goes on.
    pub max_unwritten: usize,
    /// The longest time one message may take to be written, at least twice
    /// [`unacknowledged`](Self::unacknowledged): the kernel first gives up what it holds,
    /// or a message written again elsewhere could still reach the far end.
    pub write_within: Duration,
    /// The longest time to open the connection.
    pub connect_within: Duration,
    /// The pause before a connection that did not open, or was not resumed, is opened again.
    pub reopened_after: Duration,
    /// How long a link whose connection broke, its far machine answering, keeps what it is
    /// given for the connection that resumes it. Past it, and at once where none opens, the
    /// far end is lost.
    pub resumed_within: Duration,
    /// How long what is written may stay unacknowledged before the far machine is lost
    /// ([`sockets`](Self::sockets)). The kernel sees it at its next retransmission, so up to
    /// twice as late. A machine that answers but takes nothing for so long, its process
    /// having stopped reading and its buffers being full, is lost as well.
    pub unacknowledged: Duration,
    /// How long a worker that asked for no more may take to end: past it,
    /// what waits for it goes to the other owner of each call. Over the longest its shutdown
    /// takes once its calls are drained, or that owner still hears it and refuses them.
    pub left_within: Duration,
    /// The silence after which the kernel asks the far machine whether it is there, in whole
    /// seconds, so that a link nothing is sent on is lost with it too.
    pub keepalive: Duration,
    /// How much later than the word of one proxy a message of another may still come that it
    /// took before: within it, the message does not tell that the other holds the outside
    /// address again. A proxy says so once in as long, however many connections open.
    pub settled_within: Duration,
    /// How long after the last sign of a peer at an outside address a proxy still takes that
    /// address for its own: a peer it does not reach is then sought from nowhere else.
    pub held_within: Duration,
    /// The most connections a worker holds. A proxy holds one to each of its workers.
    pub max_lines: usize,
}

/// 64·T1 (RFC 3261 §17.1.2.2): a request unanswered this long is over for its sender.
const TIMER_F: Duration = Duration::from_secs(32);

impl LinkLimits {
    /// The most bytes a link adds to a message: a certificate's facts at most.
    pub const STATED: usize = 98_304;

    pub const DEFAULT: Self = Self {
        max_message: StreamLimits::DEFAULT.max_message + Self::STATED,
        max_queued: 8_192,
        max_unwritten: 8 * 1_024 * 1_024,
        write_within: Duration::from_secs(10),
        connect_within: Duration::from_millis(500),
        reopened_after: Duration::from_millis(100),
        resumed_within: Duration::from_millis(500),
        unacknowledged: Duration::from_millis(500),
        left_within: Duration::from_secs(20),
        keepalive: Duration::from_secs(1),
        settled_within: Duration::from_millis(100),
        held_within: Duration::from_secs(10),
        max_lines: 64,
    };

    /// What a host opens and takes the connections of a link with.
    pub fn sockets(&self) -> TcpStreams {
        TcpStreams { keepalive: self.keepalive, unacknowledged: self.unacknowledged }
    }

    /// `Err` says which limit would carry nothing, or contradicts another.
    pub fn validate(&self) -> Result<(), String> {
        let counts = [
            ("max_message", self.max_message),
            ("max_queued", self.max_queued),
            ("max_unwritten", self.max_unwritten),
            ("max_lines", self.max_lines),
        ];
        let times = [
            ("write_within", self.write_within),
            ("connect_within", self.connect_within),
            ("reopened_after", self.reopened_after),
            ("resumed_within", self.resumed_within),
            ("unacknowledged", self.unacknowledged),
            ("left_within", self.left_within),
            ("settled_within", self.settled_within),
        ];
        let none = counts.into_iter().filter(|(_, most)| *most == 0).map(|(name, _)| name);
        let never = times.into_iter().filter(|(_, most)| most.is_zero()).map(|(name, _)| name);
        if let Some(name) = none.chain(never).next() {
            return Err(format!("{name} of the link is 0: it would carry nothing"));
        }
        if self.max_unwritten < self.max_message {
            return Err(format!(
                "max_unwritten of the link, {}, is under its max_message, {}: the longest \
                 message would never find room",
                self.max_unwritten, self.max_message
            ));
        }
        if self.keepalive < Duration::from_secs(1) {
            return Err(format!(
                "keepalive of the link, {:?}, is under a second: the kernel counts whole ones",
                self.keepalive
            ));
        }
        if self.unacknowledged.saturating_mul(2) > self.write_within {
            return Err(format!(
                "write_within of the link, {:?}, is under twice its unacknowledged, {:?}: a \
                 message given to another worker could still reach the first",
                self.write_within, self.unacknowledged
            ));
        }
        for (name, time) in [("write_within", self.write_within), ("left_within", self.left_within)]
        {
            if time >= TIMER_F {
                return Err(format!(
                    "{name} of the link, {time:?}, is not under {TIMER_F:?}: what it gives back \
                     would be given up already"
                ));
            }
        }
        Ok(())
    }

    /// `Err` where a message of `longest` bytes taken from a peer may not cross the link.
    pub fn carries(&self, longest: usize) -> Result<(), String> {
        let needed = longest.saturating_add(Self::STATED);
        if needed <= self.max_message {
            return Ok(());
        }
        Err(format!(
            "max_message of the link, {}, is under the {needed} bytes a message of {longest} \
             takes with what the link states of it",
            self.max_message
        ))
    }
}

impl Default for LinkLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_that_carry_nothing_or_contradict_each_other_are_refused_by_name() {
        const GOOD: LinkLimits = LinkLimits::DEFAULT;
        assert_eq!(GOOD.validate(), Ok(()));
        let refused = [
            (LinkLimits { max_message: 0, ..GOOD }, "max_message of the link is 0"),
            (LinkLimits { max_queued: 0, ..GOOD }, "max_queued of the link is 0"),
            (LinkLimits { max_lines: 0, ..GOOD }, "max_lines of the link is 0"),
            (LinkLimits { reopened_after: Duration::ZERO, ..GOOD }, "reopened_after"),
            (LinkLimits { connect_within: Duration::ZERO, ..GOOD }, "connect_within"),
            (LinkLimits { resumed_within: Duration::ZERO, ..GOOD }, "resumed_within"),
            (LinkLimits { unacknowledged: Duration::ZERO, ..GOOD }, "unacknowledged"),
            (LinkLimits { max_unwritten: GOOD.max_message - 1, ..GOOD }, "never find room"),
            (LinkLimits { keepalive: Duration::from_millis(999), ..GOOD }, "whole ones"),
            (LinkLimits { write_within: TIMER_F, ..GOOD }, "given up already"),
            (LinkLimits { left_within: Duration::ZERO, ..GOOD }, "left_within"),
            (LinkLimits { left_within: TIMER_F, ..GOOD }, "left_within of the link, 32s"),
            (LinkLimits { write_within: Duration::from_millis(999), ..GOOD }, "still reach"),
        ];
        for (limits, why) in refused {
            let said = limits.validate().expect_err(why);
            assert!(said.contains(why), "{why}: {said}");
        }
    }

    #[test]
    fn a_link_carries_the_longest_message_of_a_peer_with_what_it_states_of_it() {
        let longest = StreamLimits::DEFAULT.max_message;
        assert_eq!(LinkLimits::DEFAULT.carries(longest), Ok(()));
        assert!(LinkLimits::DEFAULT.carries(longest + 1).is_err());
        assert!(LinkLimits::DEFAULT.carries(usize::MAX).is_err());
    }
}
