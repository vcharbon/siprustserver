//! How a side's media is secured, as a command states it: each key by its
//! handle, the key itself put beside it by the shell alone (ADR-0095).

use std::fmt;
use std::sync::Arc;

use call::features::SrtpSuite;
use sip_message::sdp_sealed::KeyHandle;
use srtp::MasterKey;

/// How the media of the side a [`Far`](super::Far) states is secured. It is
/// what the session was opened with: a relay refuses any other.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FarSecurity {
    /// RTP in the clear.
    #[default]
    Plain,
    /// SRTP under these keys. `None`: the side is closed. It stays secured,
    /// and carries nothing.
    Secured(Option<FarKeys>),
}

/// The two keys of a secured side, one a direction, under one suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FarKeys {
    pub suite: SrtpSuite,
    /// The key the side's party protects under.
    pub party: KeyRef,
    /// The key the relay protects under toward the party: one it granted the
    /// side.
    pub ours: KeyRef,
    /// The relay's own name for `ours`, as its grant stated it.
    pub relay_tag: u32,
}

impl FarKeys {
    /// The party's key and the relay's. `None` where the shell held one of
    /// them no more: the relay refuses the command.
    pub fn both(&self) -> Option<(&Arc<MasterKey>, &Arc<MasterKey>)> {
        Some((self.party.key.as_ref()?, self.ours.key.as_ref()?))
    }
}

/// A key by its handle. The core states the handle alone; the shell, which
/// holds the key, puts it here as it hands the command to the relay. Two
/// references are compared, and printed, by their handles.
#[derive(Clone)]
pub struct KeyRef {
    pub handle: KeyHandle,
    pub key: Option<Arc<MasterKey>>,
}

impl KeyRef {
    /// The key of `handle`, not put here yet.
    pub fn named(handle: KeyHandle) -> Self {
        Self { handle, key: None }
    }
}

impl PartialEq for KeyRef {
    fn eq(&self, other: &Self) -> bool {
        self.handle == other.handle
    }
}

impl Eq for KeyRef {}

impl fmt::Debug for KeyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.handle.fmt(f)
    }
}
