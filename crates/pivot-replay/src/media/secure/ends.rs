//! What a leg's party states of its media, SRTP or RTP.

use std::sync::Arc;

use pivot_interpreter::{Carrier, Dir};
use sip_clock::Clock;

use super::{LegSrtp, Plain, Secured, SrtpFigures};

/// The media of a leg's party. It has no `Debug`: it may hold keys.
pub(in crate::media) enum Ends {
    Secured(Arc<Secured>),
    Plain(Plain),
}

impl Ends {
    /// The party of `leg`, its media the SRTP `srtp` where that is stated.
    pub(in crate::media) fn of(leg: &str, srtp: Option<LegSrtp>, clock: &Clock) -> Self {
        match srtp {
            Some(srtp) => Self::Secured(Secured::new(leg, srtp, clock.clone())),
            None => Self::Plain(Plain::default()),
        }
    }

    pub(in crate::media) fn secured(&self) -> Option<&Arc<Secured>> {
        match self {
            Self::Secured(srtp) => Some(srtp),
            Self::Plain(_) => None,
        }
    }

    /// `own`, which the party sends in a `carrier`, as its media travels.
    pub(in crate::media) fn described(&self, carrier: Carrier<'_>, own: &str) -> String {
        match self {
            Self::Secured(srtp) => srtp.described(carrier, own),
            Self::Plain(plain) => plain.described(carrier, own),
        }
    }

    /// `wire` crosses the leg in `dir`.
    pub(in crate::media) fn crosses(&self, dir: Dir, wire: &[u8]) {
        match self {
            Self::Secured(srtp) => srtp.crosses(dir, wire),
            Self::Plain(plain) => plain.crosses(dir, wire),
        }
    }

    /// What its SRTP did; `None` where its media is RTP.
    pub(in crate::media) fn figures(&self) -> Option<SrtpFigures> {
        self.secured().map(|srtp| srtp.figures())
    }
}
