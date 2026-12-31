//! The resolver's bounded, two-sided-TTL name cache (see the parent module).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

use sip_clock::Clock;

use super::in_flight::Call;
use super::ResolverConfig;
use crate::poison::{locked, RESOLVER_CACHE};

/// One cached resolution outcome. `None` = negative entry (lookup failed).
struct CacheEntry {
    outcome: Option<SocketAddr>,
    expires_at_ms: u64,
    /// Marked on every cache Hit; the proactive refresh reads-and-clears it to
    /// decide refresh-vs-idle-stop (see the module doc).
    used_since_refresh: Use,
}

/// Who a name's cached address served since the name was last resolved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Use {
    #[default]
    Nobody,
    By(Call),
    Several,
}

impl Use {
    fn and(self, call: Call) -> Self {
        match self {
            Self::Nobody => Self::By(call),
            Self::By(only) if only == call => self,
            Self::By(_) | Self::Several => Self::Several,
        }
    }
}

pub(super) enum CacheLookup {
    Hit(SocketAddr),
    NegativeHit,
    Miss,
}

/// Bounded, two-sided-TTL name cache. Lock-only (`std::sync::Mutex`, never
/// held across an await).
pub(super) struct NameCache {
    entries: Mutex<HashMap<String, CacheEntry>>,
    clock: Clock,
    pub(super) cfg: ResolverConfig,
}

impl NameCache {
    pub(super) fn new(clock: Clock, cfg: ResolverConfig) -> Self {
        Self { entries: Mutex::new(HashMap::new()), clock, cfg }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }

    /// What is known of the name `key`, for a packet of `call`.
    pub(super) fn lookup(&self, key: &str, call: Call) -> CacheLookup {
        let now = self.now_ms();
        let mut entries = locked(&self.entries, RESOLVER_CACHE);
        match entries.get_mut(key) {
            Some(e) if e.expires_at_ms <= now => {
                entries.remove(key);
                CacheLookup::Miss
            }
            Some(e) => match e.outcome {
                Some(addr) => {
                    e.used_since_refresh = e.used_since_refresh.and(call);
                    CacheLookup::Hit(addr)
                }
                None => CacheLookup::NegativeHit,
            },
            None => CacheLookup::Miss,
        }
    }

    /// Read-and-clear who used the name since it was last resolved, for the
    /// refresh decision: nobody where there is no live positive entry (missing,
    /// expired, or negative).
    pub(super) fn take_use(&self, key: &str) -> Use {
        let now = self.now_ms();
        let mut entries = locked(&self.entries, RESOLVER_CACHE);
        match entries.get_mut(key) {
            Some(e) if e.expires_at_ms > now && e.outcome.is_some() => {
                std::mem::take(&mut e.used_since_refresh)
            }
            _ => Use::Nobody,
        }
    }

    /// Store an outcome (positive or negative TTL by kind); returns the new
    /// size for the gauge. At the cap, expired entries are reclaimed first,
    /// then an arbitrary live entry is evicted — new names must always be able
    /// to enter, else a name-flood would pin the cache against real targets.
    pub(super) fn store(&self, key: &str, outcome: Option<SocketAddr>) -> usize {
        let now = self.now_ms();
        let ttl =
            if outcome.is_some() { self.cfg.positive_ttl_ms } else { self.cfg.negative_ttl_ms };
        let mut entries = locked(&self.entries, RESOLVER_CACHE);
        if entries.len() >= self.cfg.max_entries && !entries.contains_key(key) {
            entries.retain(|_, e| e.expires_at_ms > now);
            if entries.len() >= self.cfg.max_entries {
                if let Some(victim) = entries.keys().next().cloned() {
                    entries.remove(&victim);
                }
            }
        }
        entries.insert(
            key.to_string(),
            CacheEntry { outcome, expires_at_ms: now + ttl, used_since_refresh: Use::Nobody },
        );
        entries.len()
    }
}
