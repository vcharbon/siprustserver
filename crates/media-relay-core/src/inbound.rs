//! What a secured side's parties send, opened under their keys.
//!
//! A side keeps one context a party key for its session's life, whatever is
//! renewed or moved meanwhile: what a key took is never taken again. A datagram
//! is tried under the key stated last, then, for [`OVERLAP`] after another key
//! was stated at the same address, under the one before.

use std::time::Duration;

use rtp_wire::{demux, Demux};
use srtp::{MasterKey, Refusal, Taken, Unprotector};

use crate::answers::{DropReason, ExpectFarError};
use crate::security::MAX_SOURCES;

/// The keys the parties of one side may state over its session's life:
/// provisional. None is forgotten: what it took could be taken again.
pub const MAX_PARTY_KEYS: usize = 32;

/// How long what a party sent under its key before is still taken, once it
/// stated another at the same address: provisional.
pub const OVERLAP: Duration = Duration::from_secs(3);

/// A datagram opened: what it is, its bytes in the clear, and whether it is
/// under the current key and newer than every other of its source.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Opened {
    pub(crate) kind: Demux,
    pub(crate) len: usize,
    pub(crate) newest: bool,
}

/// The keys the parties of a side stated: `current` and `former` are places in
/// `contexts`, `former` with the instant it is heard until.
#[derive(Debug, Default)]
pub(crate) struct Inbound {
    contexts: Vec<Unprotector>,
    current: Option<usize>,
    former: Option<(usize, Duration)>,
}

impl Inbound {
    /// Hears under `party` from `now` on, and answers whether it did already.
    /// A refusal changes nothing.
    pub(crate) fn hear(
        &mut self,
        party: &MasterKey,
        same_address: bool,
        now: Duration,
    ) -> Result<bool, ExpectFarError> {
        let known = self.contexts.iter().position(|context| context.holds(party));
        let place = match known {
            Some(place) => place,
            None => self.opens(party, same_address)?,
        };
        if let Some(context) = self.contexts.get_mut(place) {
            context.restated(party).map_err(|_| ExpectFarError::TooManyPartyKeys)?;
        }
        let before = self.current.replace(place);
        if before == Some(place) {
            return Ok(true);
        }
        let until = now.saturating_add(OVERLAP);
        self.former = before.filter(|_| same_address).map(|before| (before, until));
        Ok(false)
    }

    /// The place of a context for `party`, a key not stated before.
    fn opens(&mut self, party: &MasterKey, same_address: bool) -> Result<usize, ExpectFarError> {
        let place = self.contexts.len();
        if place >= MAX_PARTY_KEYS {
            return Err(ExpectFarError::TooManyPartyKeys);
        }
        let before = self.current.filter(|_| same_address).and_then(|at| self.contexts.get(at));
        let context = match before {
            Some(before) => before.rekeyed(party).map_err(|_| ExpectFarError::TooManyPartyKeys)?,
            None => Unprotector::new(party, MAX_SOURCES),
        };
        self.contexts.push(context);
        Ok(place)
    }

    /// Opens `datagram` in place, its plain bytes at its front. One refused
    /// changes neither it nor the side.
    pub(crate) fn open(
        &mut self,
        datagram: &mut [u8],
        now: Duration,
    ) -> Result<Opened, DropReason> {
        let kind = demux(datagram);
        let refused = match self.take(self.current, kind, datagram)? {
            Ok(Taken { len, newest }) => return Ok(Opened { kind, len, newest }),
            Err(refused) => refused,
        };
        let former = self.former.filter(|(_, until)| now < *until).map(|(place, _)| place);
        if former.is_some() {
            if let Ok(Taken { len, .. }) = self.take(former, kind, datagram)? {
                return Ok(Opened { kind, len, newest: false });
            }
        }
        Err(reason(refused))
    }

    fn take(
        &mut self,
        place: Option<usize>,
        kind: Demux,
        datagram: &mut [u8],
    ) -> Result<Result<Taken, Refusal>, DropReason> {
        let context = place.and_then(|place| self.contexts.get_mut(place));
        let context = context.ok_or(DropReason::NotAuthentic)?;
        match kind {
            Demux::Rtp => Ok(context.take_rtp(datagram)),
            Demux::Rtcp => Ok(context.take_rtcp(datagram)),
            Demux::Neither => Err(DropReason::Malformed),
        }
    }
}

const fn reason(refusal: Refusal) -> DropReason {
    match refusal {
        Refusal::TooShort { .. }
        | Refusal::TooLong { .. }
        | Refusal::BufferTooSmall { .. }
        | Refusal::Header(_)
        | Refusal::NotRtcp => DropReason::Malformed,
        Refusal::Unencrypted | Refusal::OtherMki | Refusal::AuthenticationFailed => {
            DropReason::NotAuthentic
        }
        Refusal::Repeated | Refusal::TooOld => DropReason::Replayed,
        Refusal::TooManySources | Refusal::KeyExhausted => DropReason::KeySpent,
    }
}
