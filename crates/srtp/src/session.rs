//! What a context keeps of the master key it runs under: all but its sources.

use crate::budget::Budget;
use crate::identity::Identity;
use crate::key::{MasterKey, OtherKey, RekeyError};
use crate::mki::Mki;
use crate::refusal::Refusal;
use crate::suite::Suite;
use crate::transform::Transforms;

pub(crate) struct Session {
    pub(crate) suite: Suite,
    pub(crate) transforms: Transforms,
    pub(crate) budget: Budget,
    mki: Option<Mki>,
    identity: Identity,
}

impl Session {
    pub(crate) fn open(key: MasterKey) -> Self {
        Self {
            suite: key.suite(),
            transforms: Transforms::derive(&key),
            budget: Budget::new(key.lifetime()),
            identity: Identity::of(&key),
            mki: key.into_mki(),
        }
    }

    /// The session that follows this one under a new `key`. The key this one
    /// holds is refused: its indices would be free to use again.
    pub(crate) fn rekeyed(&self, key: MasterKey) -> Result<Self, RekeyError> {
        if self.holds(&key) {
            return Err(RekeyError::SameKey);
        }
        Ok(Self::open(key))
    }

    pub(crate) fn restated(&mut self, _key: MasterKey) -> Result<(), OtherKey> {
        Err(OtherKey)
    }

    pub(crate) fn holds(&self, key: &MasterKey) -> bool {
        self.identity == Identity::of(key)
    }

    /// The octets of the key's MKI, none when it states none.
    pub(crate) fn mki(&self) -> &[u8] {
        self.mki.as_ref().map_or(&[], Mki::octets)
    }

    /// Whether a packet carries the key's MKI. Compared octet by octet: a call
    /// to `memcmp`, for the none most keys state too, costs a quarter of a
    /// packet's time.
    pub(crate) fn check_mki(&self, carried: &[u8]) -> Result<(), Refusal> {
        if carried.iter().eq(self.mki()) {
            Ok(())
        } else {
            Err(Refusal::OtherMki)
        }
    }

    pub(crate) fn rtp_overhead(&self) -> usize {
        self.suite.rtp_overhead().saturating_add(self.mki().len())
    }

    pub(crate) fn rtcp_overhead(&self) -> usize {
        self.suite.rtcp_overhead().saturating_add(self.mki().len())
    }
}
