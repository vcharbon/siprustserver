//! Which party faces a side: the one its controller stated last.

use std::net::SocketAddr;

use crate::session::FarAddress;

/// The party a side faces, numbered over the side's life, and the RTP and RTCP
/// addresses it was stated at. A statement at another address, or of another
/// party key, is of another party. One that closes the side, or changes its
/// direction or its source alone, is of the same, and so is one made at the
/// same address once the side was closed or secured anew.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Facing {
    pub(crate) party: u64,
    at: Option<(SocketAddr, Option<SocketAddr>)>,
}

impl Facing {
    /// Whether the party was stated at the address of `far`.
    pub(crate) fn is_at(&self, far: &FarAddress) -> bool {
        self.at == Some((far.rtp, far.rtcp))
    }

    /// `far` is stated, `rekeyed` when its party has another key.
    pub(crate) fn state(&mut self, far: &FarAddress, rekeyed: bool) {
        if far.closes() || (self.is_at(far) && !rekeyed) {
            return;
        }
        *self = Self { party: self.party.saturating_add(1), at: Some((far.rtp, far.rtcp)) };
    }
}
