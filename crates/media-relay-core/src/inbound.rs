//! What a secured side's parties send, opened under their keys.
//!
//! A side keeps the contexts of the [`HEARD_KEYS`] party keys stated last,
//! whatever is renewed or moved meanwhile, and of each older one its identity
//! alone: stated again, it is refused. So what a key took is never taken again.
//! A datagram is tried under the key stated last, then, for [`OVERLAP`] after
//! another key was stated at the same RTP address, under the one before.

use std::time::Duration;

use rtp_wire::{demux, Demux};
use srtp::{KeyIdentity, MasterKey, Refusal, Taken, Unprotector};

use crate::answers::{DropReason, ExpectFarError};
use crate::security::MAX_SOURCES;

/// The keys the parties of one side may state over its session's life, each
/// known for that long: provisional. About a day, where the refreshes of both
/// ends each state a new one each 45 s.
pub const MAX_PARTY_KEYS: usize = 4_096;

/// The party keys a side keeps a context of, and takes stated again:
/// provisional.
pub const HEARD_KEYS: usize = 32;

/// How long what a party sent under its key before is still taken, once it
/// stated another at the same RTP address: provisional.
pub const OVERLAP: Duration = Duration::from_secs(3);

/// A datagram opened: what it is, its bytes in the clear, and whether it is
/// under the current key and newer than every other of its source.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Opened {
    pub(crate) kind: Demux,
    pub(crate) len: usize,
    pub(crate) newest: bool,
}

/// The context of a party key, and the statement that named it last.
#[derive(Debug)]
struct Heard {
    key: KeyIdentity,
    context: Unprotector,
    stated: u64,
}

/// The keys the parties of a side stated, over `statements` statements.
/// `current` and `former` are places in `heard`, `former` with the instant it is
/// heard until; the two are the keys stated last, whose places no other takes.
#[derive(Debug, Default)]
pub(crate) struct Inbound {
    heard: Vec<Heard>,
    retired: Vec<KeyIdentity>,
    statements: u64,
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
        let key = KeyIdentity::of(party);
        let place = match self.heard.iter().position(|heard| heard.key == key) {
            Some(place) => place,
            None => self.opens(party, key, same_address)?,
        };
        self.statements = self.statements.saturating_add(1);
        if let Some(Heard { context, stated, .. }) = self.heard.get_mut(place) {
            context.restated(party).map_err(|_| ExpectFarError::RetiredPartyKey)?;
            *stated = self.statements;
        }
        let before = self.current.replace(place);
        if before == Some(place) {
            return Ok(true);
        }
        let until = now.saturating_add(OVERLAP);
        self.former = before.filter(|_| same_address).map(|before| (before, until));
        Ok(false)
    }

    /// The place of a context for `party`, which is `key`, not in `heard`: a new
    /// one, or the one of the key stated longest ago, retired.
    fn opens(
        &mut self,
        party: &MasterKey,
        key: KeyIdentity,
        same_address: bool,
    ) -> Result<usize, ExpectFarError> {
        if self.retired.iter().fold(false, |known, retired| known | (*retired == key)) {
            return Err(ExpectFarError::RetiredPartyKey);
        }
        let place = self.heard.len();
        if place.saturating_add(self.retired.len()) >= MAX_PARTY_KEYS {
            return Err(ExpectFarError::TooManyPartyKeys);
        }
        let before = self.current.filter(|_| same_address).and_then(|at| self.heard.get(at));
        let context = match before {
            Some(Heard { context, .. }) => {
                context.succeeded(party).map_err(|_| ExpectFarError::RetiredPartyKey)?
            }
            None => Unprotector::new(party, MAX_SOURCES),
        };
        let opened = Heard { key, context, stated: self.statements };
        if place < HEARD_KEYS {
            self.heard.push(opened);
            return Ok(place);
        }
        let oldest = self.heard.iter_mut().enumerate().min_by_key(|(_, heard)| heard.stated);
        let (place, oldest) = oldest.ok_or(ExpectFarError::TooManyPartyKeys)?;
        self.retired.push(std::mem::replace(oldest, opened).key);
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
        let heard = place.and_then(|place| self.heard.get_mut(place));
        let context = &mut heard.ok_or(DropReason::NotAuthentic)?.context;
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
