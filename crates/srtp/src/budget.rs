//! The packets a master key still serves (RFC 3711 §9.2, RFC 4568 §6.1).

use crate::key::Lifetime;
use crate::refusal::Refusal;

/// The packets of each kind one key serves, whatever their sources: an AEAD
/// key is limited over all of them (RFC 7714 §10).
const MAX_SRTP: u64 = 1 << 48;
const MAX_SRTCP: u64 = 1 << 31;

/// The packets a key still serves, over all its sources. It serves none of
/// either kind once one of the two is 0: the caller negotiates a new key well
/// before. Under SDES it does so by 2^31 packets in all at the latest, a limit
/// no context counts for it (RFC 4568 §6.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketsLeft {
    pub srtp: u64,
    pub srtcp: u64,
}

/// The packets a context took under its key, and the most it takes.
#[derive(Debug)]
pub(crate) struct Budget {
    rtp: u64,
    rtcp: u64,
    max_rtp: u64,
    max_rtcp: u64,
}

impl Budget {
    pub(crate) fn new(lifetime: Option<Lifetime>) -> Self {
        let mut budget = Self { rtp: 0, rtcp: 0, max_rtp: 0, max_rtcp: 0 };
        budget.limit(lifetime);
        budget
    }

    /// The most packets the key serves, those already taken among them.
    pub(crate) fn limit(&mut self, lifetime: Option<Lifetime>) {
        self.max_rtp = lifetime.map_or(MAX_SRTP, |l| l.packets().saturating_sub(1));
        self.max_rtcp = self.max_rtp.min(MAX_SRTCP);
    }

    /// Whether the key serves one more packet. Either kind used up retires
    /// the key for both (RFC 3711 §9.2, "whichever occurs before").
    pub(crate) const fn check(&self) -> Result<(), Refusal> {
        if self.rtp >= self.max_rtp || self.rtcp >= self.max_rtcp {
            return Err(Refusal::KeyExhausted);
        }
        Ok(())
    }

    pub(crate) const fn left(&self) -> PacketsLeft {
        PacketsLeft {
            srtp: self.max_rtp.saturating_sub(self.rtp),
            srtcp: self.max_rtcp.saturating_sub(self.rtcp),
        }
    }

    pub(crate) const fn spend_rtp(&mut self) {
        self.rtp = self.rtp.saturating_add(1);
    }

    pub(crate) const fn spend_rtcp(&mut self) {
        self.rtcp = self.rtcp.saturating_add(1);
    }

    /// A budget with `rtp` and `rtcp` packets already taken.
    #[cfg(test)]
    pub(crate) fn spent(rtp: u64, rtcp: u64) -> Self {
        Self { rtp, rtcp, ..Self::new(None) }
    }
}
