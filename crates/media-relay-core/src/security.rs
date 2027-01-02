//! The keys of a session's sides: ours, which seals what leaves toward a side's
//! party, and the party's, which opens what it sends.
//!
//! Each time a side is secured or put in the clear starts an **epoch** of it,
//! numbered over the whole of a media owner's sessions. A datagram decided
//! toward the side in one epoch leaves in no other.
//!
//! What a session keeps is bounded, each part taken as it is used. A side whose
//! parties fill every place takes 4.5 MiB: 3.5 for the sources heard under
//! [`HEARD_KEYS`](crate::HEARD_KEYS) keys, 0.6 for those sealed
//! ([`SENT_SOURCES`](crate::SENT_SOURCES)) and 0.1 for the identities of
//! [`MAX_PARTY_KEYS`](crate::MAX_PARTY_KEYS). Only a party that authenticates
//! fills the first, and statements alone the last. A side under one key each way
//! takes 8 KiB.

use std::num::NonZeroU16;
use std::time::Duration;

use srtp::MasterKey;

use crate::answers::{ExpectFarError, FarChange};
use crate::ids::{SessionId, Side};
use crate::inbound::Inbound;
use crate::outbound::Outbound;
use crate::session::{FarAddress, SideState};
use crate::sessions::MediaSessions;
use crate::source::Window;

/// The sources one key of a party's is heard of: provisional. A source keeps its
/// place as long as the key.
pub const MAX_SOURCES: NonZeroU16 = match NonZeroU16::new(64) {
    Some(sources) => sources,
    None => NonZeroU16::MIN,
};

/// A key the relay may seal a side's datagrams under. Its `tag` names it in
/// statements. It was never used, and is given to one side of one session.
#[derive(Debug)]
pub struct OurKey {
    pub tag: u32,
    pub key: MasterKey,
}

/// How a side's media crosses.
#[derive(Debug)]
pub enum SideSecurity {
    /// RTP and RTCP in the clear.
    Plain,
    /// SRTP and SRTCP, sealed under the one of these keys the side's first
    /// statement names.
    Secured(Vec<OurKey>),
}

/// The keys a secured side's far party is spoken to and heard under.
#[derive(Debug, Clone, Copy)]
pub struct FarKeys<'k> {
    /// The tag of ours.
    pub ours: u32,
    /// The party's own.
    pub party: &'k MasterKey,
}

/// The keys of a session's two sides.
#[derive(Debug, Default)]
pub(crate) struct Security {
    pub(crate) a: SideKeys,
    pub(crate) b: SideKeys,
}

/// The keys of one side. `epoch` is 0 until the side is secured first;
/// `outbound` is `None` on a side in the clear.
#[derive(Debug, Default)]
pub(crate) struct SideKeys {
    pub(crate) epoch: u64,
    pub(crate) outbound: Option<Outbound>,
    pub(crate) inbound: Inbound,
}

impl Security {
    pub(crate) fn side(&mut self, side: Side) -> &mut SideKeys {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    pub(crate) fn is_secured(&self, side: Side) -> bool {
        match side {
            Side::A => self.a.outbound.is_some(),
            Side::B => self.b.outbound.is_some(),
        }
    }
}

impl MediaSessions {
    /// `side` of `session` crosses as `security` says from now on, under none of
    /// the keys it had: the first time, or anew. It hears no one and is sent
    /// nothing until its far address is stated again, and what was decided
    /// toward it before is not sealed. What its parties' keys took stays known,
    /// so none of it is taken again. The other side keeps its keys.
    pub fn secure(
        &mut self,
        session: SessionId,
        side: Side,
        security: SideSecurity,
    ) -> Result<(), ExpectFarError> {
        let not_held = ExpectFarError::NotHeld(session);
        let held = self.sessions.get_mut(&session).ok_or(not_held)?;
        let state = held.side_slot(side).as_mut().ok_or(not_held)?;
        state.unstate();
        let outbound = match security {
            SideSecurity::Plain if held.security.is_none() => return Ok(()),
            SideSecurity::Plain => None,
            SideSecurity::Secured(ours) => Some(Outbound::holding(ours)),
        };
        self.epochs = self.epochs.saturating_add(1);
        let keys = held.security.get_or_insert_default().side(side);
        keys.epoch = self.epochs;
        keys.outbound = outbound;
        Ok(())
    }

    /// [`expect_far`](Self::expect_far) of a secured side, its party spoken to
    /// and heard under `keys`.
    ///
    /// The first statement since the side was secured binds it to the key of
    /// ours it names; one that names another is refused. Under that key every
    /// index is spent once, however many statements repeat it, move the party
    /// or name another party's key.
    ///
    /// A party key the side heard under before goes on with what it took, at
    /// any address: a party that starts its rollover counters again under it is
    /// not heard (RFC 4568 §7.1.4 has it change its key). A new one stated at the
    /// RTP address the side had last, closed or renewed since or not, carries the
    /// counters on, and what was sent under the one before is taken for
    /// [`OVERLAP`](crate::OVERLAP) more, moving no source. While the side is
    /// closed none of its packets is opened, so they count toward the 2^15 a
    /// source may lose before its counter is lost.
    pub fn expect_secured_far(
        &mut self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        keys: FarKeys<'_>,
        now: Duration,
    ) -> Result<FarChange, ExpectFarError> {
        let not_held = ExpectFarError::NotHeld(session);
        let held = self.sessions.get_mut(&session).ok_or(not_held)?;
        let state = match side {
            Side::A => held.a.as_mut(),
            Side::B => held.b.as_mut(),
        };
        let state = state.ok_or(not_held)?;
        let keys_of_side = held.security.as_deref_mut().map(|security| security.side(side));
        let Some(SideKeys { outbound: Some(outbound), inbound, .. }) = keys_of_side else {
            return Err(ExpectFarError::PlainSide(side));
        };
        for address in [Some(far.rtp), far.rtcp].into_iter().flatten() {
            self.config.usable(address)?;
        }
        outbound.serves(keys.ours, keys.party.suite())?;
        let same_address = state.facing.is_at(&far);
        let same_key = inbound.hear(keys.party, same_address, now)?;
        outbound.speak(keys.ours);
        if same_key && state.stated == Some(far) {
            return Ok(FarChange::Unchanged);
        }
        state.facing.state(&far, !same_key);
        state.state_far(far, now);
        Ok(FarChange::Changed)
    }
}

impl SideState {
    /// The side as it was before any statement, its ports and counters kept.
    fn unstate(&mut self) {
        self.stated = None;
        self.held_rtp = None;
        self.held_rtcp = None;
        self.window = Window::default();
    }
}
