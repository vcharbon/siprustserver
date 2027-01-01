//! What a secured side's parties send, opened under their keys.

use std::time::Duration;

use rtp_wire::Demux;
use srtp::MasterKey;

use crate::answers::{DropReason, ExpectFarError};

/// The keys the parties of one side may state over its session's life:
/// provisional. None is forgotten: forgotten, what it took could be taken
/// again.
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

/// The keys the parties of a side stated.
#[derive(Debug, Default)]
pub(crate) struct Inbound {}

impl Inbound {
    pub(crate) fn hear(
        &mut self,
        _party: &MasterKey,
        _same_address: bool,
        _now: Duration,
    ) -> Result<bool, ExpectFarError> {
        Ok(false)
    }

    pub(crate) fn open(&mut self, _: &mut [u8], _: Duration) -> Result<Opened, DropReason> {
        Err(DropReason::NotAuthentic)
    }
}
