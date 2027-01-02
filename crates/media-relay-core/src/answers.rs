//! What the relay answers: to a command, to a datagram, and unprompted.

use std::net::SocketAddr;
use std::time::Duration;

use crate::ids::{SessionId, Side};
use crate::session::SessionReport;

/// Why a datagram is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// No session holds the port: never allocated, or released. Counted in
    /// [`RelayCounters`](crate::RelayCounters).
    UnknownPort,
    /// A foreign source: not exactly the side's stated address of the port's
    /// component (another port of the stated IP included), or one a learned
    /// side does not admit (`source`). Counted on the arrival side.
    StrictSource,
    /// The side's far address is not stated yet, so it hears no one. Counted
    /// on the arrival side.
    NotStated,
    /// The other side is not allocated, or states no address of the
    /// datagram's component. Counted on the arrival side.
    NoDestination,
    /// RTP toward a side whose stated direction receives nothing
    /// (`SendOnly`, `Inactive`, RFC 3264 §6.1). Counted on the arrival side.
    Withheld,
    /// Neither RTP nor RTCP, or not whole, at a secured side's port or toward
    /// a secured side. Counted on the arrival side.
    Malformed,
    /// At a secured side's port, under no key its party states: forged,
    /// unencrypted, or protected under another key. Counted on the arrival
    /// side.
    NotAuthentic,
    /// At a secured side's port, its index taken before or too far behind the
    /// highest to tell. Counted on the arrival side.
    Replayed,
    /// At a secured side's port, from one more source than a key takes
    /// ([`MAX_SOURCES`](crate::MAX_SOURCES)), or past what the key serves.
    /// Counted on the arrival side.
    KeySpent,
}

/// Why a datagram decided toward a side is not sent. Counted on the side it
/// was to leave from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsealed {
    /// The side it was decided for is gone, or runs under other keys since.
    Withdrawn,
    /// No whole RTP or RTCP packet, or too long for the buffer once sealed.
    Malformed,
    /// Its number was sent under the side's key, or is too far behind to
    /// tell.
    Repeated,
    /// Its number is far from its source's others, which no restart explains
    /// yet (`numbering`).
    Unconfirmed,
    /// A new source, past those its party has sealed under the key
    /// ([`PARTY_SOURCES`](crate::PARTY_SOURCES)), past the key's
    /// ([`SENT_SOURCES`](crate::SENT_SOURCES)) or of a party another has
    /// followed since; or past what the key serves.
    KeySpent,
}

/// An allocation the relay cannot make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AllocateError {
    #[error("every pair of the range is held")]
    Exhausted,
}

/// A statement of a far address the relay refuses; the side keeps what it
/// had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExpectFarError {
    /// The session, or its side, is not held: never allocated, or released.
    #[error("session {0:?} or its side is not held")]
    NotHeld(SessionId),
    /// The address is on one of the relay's own IPs, whatever its port: the
    /// relay would send its datagrams back into itself.
    #[error("{0} is on one of the relay's own IPs")]
    OwnAddress(SocketAddr),
    /// The address names no single host: it is unspecified, multicast or
    /// broadcast. The unspecified address stated `Inactive`, with no RTCP
    /// address and its source stated, is taken: it closes the side.
    #[error("{0} names no single host")]
    NotOneHost(SocketAddr),
    /// The address's port is 0: the stream is disabled (RFC 3264 §5.1), and
    /// no datagram can be sent to it.
    #[error("{0} is on port 0, a disabled stream (RFC 3264 §5.1)")]
    PortZero(SocketAddr),
    /// The side is secured, and the statement names no keys.
    #[error("side {0:?} is secured, and the statement names no keys")]
    SecuredSide(Side),
    /// The side is in the clear, and the statement names keys.
    #[error("side {0:?} is in the clear, and the statement names keys")]
    PlainSide(Side),
    /// The side was given no key of this tag since it was last secured, or
    /// speaks under another one of them already.
    #[error("the side speaks under no key tagged {0}")]
    UnknownKey(u32),
    /// The party's key is of another suite than the side's.
    #[error("the party's key is of another suite than the side's")]
    OtherSuite,
    /// The side's parties stated as many keys as a side takes
    /// ([`MAX_PARTY_KEYS`](crate::MAX_PARTY_KEYS)).
    #[error("the side's parties stated as many keys as a side takes")]
    TooManyPartyKeys,
    /// The party's key was stated before, and as many others since as a side
    /// keeps a context of ([`HEARD_KEYS`](crate::HEARD_KEYS)).
    #[error("the party's key was given up for others since")]
    RetiredPartyKey,
}

/// What a statement of a side's far address did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FarChange {
    /// The far address is stated for the first time, or differs from the
    /// one stated in its addresses, its direction or its source: from the
    /// next datagram on, the side hears as the new one states and the other
    /// side's datagrams go to it as its direction lets them. A learned side
    /// stated anew with only its direction changed keeps the sources it
    /// holds and opens no window (`source`).
    Changed,
    /// The addresses, the direction and the source are the ones already
    /// stated: nothing changes.
    Unchanged,
}

/// What a release did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Release {
    /// The session is gone and its pairs are free; its last report.
    Released(Box<SessionReport>),
    /// The relay held no such session, so nothing changed: a repeated
    /// release, or one for a session never allocated.
    NotHeld,
}

/// What the relay raises unprompted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// The relay forwarded no datagram of `session` for the configured
    /// inactivity time since `idle_since`. Raised again each inactivity
    /// time the session stays silent; it stays until it is released.
    Inactive { session: SessionId, idle_since: Duration },
    /// The relay let `session` go with no release from its controller: its
    /// pairs are free as a release frees them. Raised by the relay that
    /// removes the session, never by this crate.
    Gone { session: SessionId },
}

impl Notice {
    /// The session the notice is of.
    pub fn session(&self) -> SessionId {
        match self {
            Notice::Inactive { session, .. } | Notice::Gone { session } => *session,
        }
    }
}
