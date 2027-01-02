//! A datagram's leaving: sealed toward a secured side, at the instant
//! it is sent and not when it was decided, since it may wait between the two.

use std::time::Duration;

use rtp_wire::{demux, Demux};

use crate::answers::Unsealed;
use crate::arrival::{copied, Carried};
use crate::ids::{Place, SessionId, Side};
use crate::outbound::Said;
use crate::reports::Sent;
use crate::session::Session;
use crate::sessions::MediaSessions;

/// A datagram decided toward a side and not sent yet: the side, the epoch of its
/// keys (`security`), the party it is from (`facing`) and the instant it
/// arrived. It holds no key, and seals one datagram.
#[derive(Debug)]
pub struct Leaving {
    session: SessionId,
    side: Side,
    epoch: u64,
    said: Said,
}

impl Leaving {
    /// Of the datagram that arrived at `place`, `said` there, toward the other
    /// side, in `epoch` of its keys.
    pub(crate) fn toward(place: Place, epoch: u64, said: Said) -> Self {
        Self { session: place.session, side: place.side.other(), epoch, said }
    }

    /// In a session neither of whose sides was ever secured.
    pub(crate) fn in_the_clear(place: Place, arrived: Duration) -> Self {
        Self::toward(place, 0, Said { arrived, party: 0 })
    }
}

impl MediaSessions {
    /// Seals `datagram`, which is `leaving`, in the clear, as its side's keys
    /// have it, and answers where the bytes to send are: in `room`, or as they
    /// were given toward a side in the clear. It is sent at once, or never: its
    /// index is spent. Sealed, it is the session's activity as it arrived.
    ///
    /// One decided before the side was secured anew, put in the clear or
    /// released is not sealed, nor is one the key may not carry; each is
    /// counted on its side while the side is held.
    pub fn seal(
        &mut self,
        leaving: Leaving,
        datagram: &[u8],
        room: &mut Vec<u8>,
    ) -> Result<Carried, Unsealed> {
        let held = self.sessions.get_mut(&leaving.session).ok_or(Unsealed::Withdrawn)?;
        held.seal(&leaving, Carried::AsGiven, datagram, room)
    }
}

impl Session {
    /// [`MediaSessions::seal`] of the datagram whose bytes are `carried`.
    pub(crate) fn seal(
        &mut self,
        &Leaving { side, epoch, said, .. }: &Leaving,
        carried: Carried,
        datagram: &[u8],
        room: &mut Vec<u8>,
    ) -> Result<Carried, Unsealed> {
        let keys = self.security.as_deref_mut().map(|security| security.side(side));
        let mut sent = Sent::Other;
        let sealed = match keys {
            None if epoch == 0 => return Ok(carried),
            Some(keys) if keys.epoch == epoch => match &mut keys.outbound {
                None => return Ok(carried),
                Some(outbound) => {
                    if carried == Carried::AsGiven {
                        copied(datagram, room);
                    }
                    sent = Sent::of(demux(room), room);
                    outbound.seal(room, said)
                }
            },
            _ => Err(Unsealed::Withdrawn),
        };
        if sealed.is_ok() {
            self.last_activity = self.last_activity.max(said.arrived);
        }
        if let Some(state) = self.side_slot(side) {
            match sealed {
                Ok(kind) => {
                    state.counters.sends(room.len(), kind == Demux::Rtcp);
                    let party = state.facing.party;
                    state.statistics.sends(kind, room.len(), sent, party, said.arrived);
                }
                Err(why) => state.counters.unsealed.count(why),
            }
        }
        sealed.map(|_| Carried::InRoom)
    }
}
