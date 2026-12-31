//! What the relay answers: to a command, to a datagram, and unprompted.

use std::net::SocketAddr;
use std::time::Duration;

use crate::ids::SessionId;
use crate::session::SessionReport;

/// What becomes of one datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Send the datagram, unchanged, from local port `from` to `to`.
    Forward { from: u16, to: SocketAddr },
    /// Drop it; the reason is counted.
    Drop(DropReason),
}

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
    /// inactivity time since `idle_since`. Raised once per session; the
    /// session stays until it is released.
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
