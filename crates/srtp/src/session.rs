//! What a context keeps of the master key it runs under: all but its sources.

use crate::budget::Budget;
use crate::identity::KeyIdentity;
use crate::key::{MasterKey, OtherKey, RekeyError, MAX_KEYS};
use crate::mki::Mki;
use crate::refusal::Refusal;
use crate::suite::Suite;
use crate::transform::Transforms;

pub(crate) struct Session {
    pub(crate) suite: Suite,
    pub(crate) transforms: Transforms,
    pub(crate) budget: Budget,
    mki: Option<Mki>,
    identity: KeyIdentity,
    /// The keys the session ran under before this one.
    retired: Vec<KeyIdentity>,
}

impl Session {
    pub(crate) fn open(key: &MasterKey) -> Self {
        Self {
            suite: key.suite(),
            transforms: Transforms::derive(key),
            budget: Budget::new(key.lifetime()),
            identity: KeyIdentity::of(key),
            retired: Vec::new(),
            mki: key.mki().cloned(),
        }
    }

    /// The session that follows this one under a new `key`. One it ran under is
    /// refused, told from all of them in constant time: its indices would be free
    /// to use again.
    pub(crate) fn rekeyed(&self, key: &MasterKey) -> Result<Self, RekeyError> {
        let new = Self::open(key);
        let mut retired = self.retired.clone();
        retired.push(self.identity.clone());
        if retired.iter().fold(false, |served, before| served | (*before == new.identity)) {
            return Err(RekeyError::SameKey);
        }
        if retired.len() >= MAX_KEYS {
            return Err(RekeyError::TooManyKeys);
        }
        Ok(Self { retired, ..new })
    }

    /// [`rekeyed`](Self::rekeyed), told of this key alone of those before.
    pub(crate) fn succeeded(&self, key: &MasterKey) -> Result<Self, RekeyError> {
        if self.holds(key) {
            return Err(RekeyError::SameKey);
        }
        Ok(Self::open(key))
    }

    /// Takes the MKI and the lifetime `key` states, once it is the key held.
    pub(crate) fn restated(&mut self, key: &MasterKey) -> Result<(), OtherKey> {
        if !self.holds(key) {
            return Err(OtherKey);
        }
        self.budget.limit(key.lifetime());
        self.mki = key.mki().cloned();
        Ok(())
    }

    pub(crate) fn holds(&self, key: &MasterKey) -> bool {
        self.identity == KeyIdentity::of(key)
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
