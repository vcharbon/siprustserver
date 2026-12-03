//! The direction the relay is told for each side. From the answer on, each
//! side's is its party's own (RFC 3264 §6.1). Before it, each is narrowed by
//! what may cross before the answer ([`allowed`]): a side is told it sends,
//! or receives, only where its party's description and every operand that
//! bounds early media let it. Both sides are narrowed, so a relay that
//! withholds media only toward a party that receives nothing, and one that
//! also drops what a party sends against its direction, carry the same media.

use super::{Crossing, Direction, MediaBeforeAnswer};

impl Direction {
    /// Whether a party stating this direction sends: `sendrecv` and
    /// `sendonly`.
    pub fn sends(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::SendOnly)
    }

    /// Whether a party stating this direction receives: `sendrecv` and
    /// `recvonly`.
    pub fn receives(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::RecvOnly)
    }

    /// The direction of a party that sends where `sends` and receives where
    /// `receives`.
    fn of(sends: bool, receives: bool) -> Self {
        match (sends, receives) {
            (true, true) => Direction::SendRecv,
            (true, false) => Direction::SendOnly,
            (false, true) => Direction::RecvOnly,
            (false, false) => Direction::Inactive,
        }
    }

    /// The narrowest of this direction and `other`: sending and receiving
    /// where both do.
    pub fn narrowed(self, other: Direction) -> Self {
        Self::of(self.sends() && other.sends(), self.receives() && other.receives())
    }

    /// This direction as the other party of the stream sees it: what one
    /// sends, the other receives.
    pub fn mirrored(self) -> Self {
        Self::of(self.receives(), self.sends())
    }
}

/// Which way media may cross, from the callee's view. From the answer on
/// (`answered`) both ways, the descriptions' own directions bounding it
/// alone. Before it, the narrowest of the operands that bound early media:
/// `policy` (the callee's media toward the caller where `from_callee` is
/// allowed, the caller's toward the callee where `from_caller` is), and the
/// direction the attached early dialog's latest `P-Early-Media` states
/// (RFC 5009; `sendonly`: toward the caller only, `recvonly`: toward the
/// callee only), both ways where it states none.
pub(super) fn allowed(
    answered: bool,
    early_media: Option<Direction>,
    policy: MediaBeforeAnswer,
) -> Direction {
    if answered {
        return Direction::SendRecv;
    }
    let crosses = |crossing| crossing == Crossing::Allowed;
    let by_policy = Direction::of(crosses(policy.from_callee), crosses(policy.from_caller));
    early_media.unwrap_or_default().narrowed(by_policy)
}

/// The directions the relay is told for the caller side and the callee side
/// of parties stating `caller` and `callee`, while `allowed` (from the
/// callee's view) bounds what crosses.
pub(super) fn told(caller: Direction, callee: Direction, allowed: Direction) -> [Direction; 2] {
    [caller.narrowed(allowed.mirrored()), callee.narrowed(allowed)]
}

#[cfg(test)]
#[path = "directions/tests.rs"]
mod tests;
