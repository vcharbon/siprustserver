//! A datagram's leaving: sealed in place toward a secured side, at the instant
//! it is sent and not when it was decided, since it may wait between the two.

use std::time::Duration;

use crate::answers::Unsealed;
use crate::ids::{SessionId, Side};
use crate::sessions::MediaSessions;

/// A datagram decided toward a side and not sent yet: the side, the epoch of its
/// keys (`security`) and the instant the datagram arrived. It holds no key, and
/// seals one datagram.
#[derive(Debug)]
pub struct Leaving {
    session: SessionId,
    side: Side,
    epoch: u64,
    arrived: Duration,
}

impl Leaving {
    pub(crate) fn new(session: SessionId, side: Side, epoch: u64, arrived: Duration) -> Self {
        Self { session, side, epoch, arrived }
    }

    /// Toward a side of a session neither of whose sides was ever secured.
    pub(crate) fn in_the_clear(session: SessionId, side: Side, arrived: Duration) -> Self {
        Self::new(session, side, 0, arrived)
    }
}

impl MediaSessions {
    /// Seals the datagram `leaving`, in the clear in the first `len` bytes of
    /// `buffer`, as its side's keys have it, and answers the bytes to send, at
    /// the front of `buffer` too: as they were toward a side in the clear. It is
    /// sent at once, or never: its index is spent.
    ///
    /// One decided before the side was secured anew, put in the clear or
    /// released is not sealed, nor is one the key may not carry; each is
    /// counted on its side while the side is held.
    pub fn seal(
        &mut self,
        leaving: Leaving,
        buffer: &mut [u8],
        len: usize,
    ) -> Result<usize, Unsealed> {
        let Leaving { session, side, epoch, arrived } = leaving;
        let held = self.sessions.get_mut(&session).ok_or(Unsealed::Withdrawn)?;
        let keys = held.security.as_deref_mut().map(|security| security.side(side));
        let sealed = match keys {
            None if epoch == 0 => return Ok(len),
            Some(keys) if keys.epoch == epoch => match &mut keys.outbound {
                None => return Ok(len),
                Some(outbound) => outbound.seal(buffer, len, arrived),
            },
            _ => Err(Unsealed::Withdrawn),
        };
        if let Some(state) = held.side_slot(side) {
            match sealed {
                Ok(len) => state.counters.sent.add(len),
                Err(why) => state.counters.unsealed.count(why),
            }
        }
        sealed
    }
}
