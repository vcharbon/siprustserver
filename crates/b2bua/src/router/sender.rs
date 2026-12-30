//! Who sent a message, as a leg is told to be with it or not: an authenticated peer
//! (ADR-0087), or, where nobody proves a name, whoever is of one trust zone.

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use call::{Leg, LegPeer};

/// Who sent a message. A home has authenticated peers or zones, never both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sender<'a> {
    /// Nobody authenticated, on a home whose zones the host does not tell apart.
    Unknown,
    Peer(&'a str),
    /// Of this trust zone.
    In(&'a str),
}

impl<'a> Sender<'a> {
    pub(super) fn of(peer: Option<&'a str>, zone: Option<&'a str>) -> Self {
        peer.map(Self::Peer).or(zone.map(Self::In)).unwrap_or(Self::Unknown)
    }

    /// Who sent what `event` carries; [`Self::Unknown`] for one of this node's own.
    pub(super) fn of_event(event: &'a CallEvent) -> Self {
        match event {
            CallEvent::Sip { peer, zone, .. } | CallEvent::Cancelled { peer, zone, .. } => {
                Self::of(peer.as_deref(), zone.as_deref())
            }
            _ => Self::Unknown,
        }
    }

    /// Whom `leg` is with.
    pub(super) fn with(leg: &'a Leg) -> Self {
        Self::of(leg.peer_name(), leg.zone.as_deref())
    }

    pub(super) fn name(self) -> Option<&'a str> {
        match self {
            Self::Unknown => None,
            Self::Peer(name) | Self::In(name) => Some(name),
        }
    }

    /// The peer a leg it opens is with, `wrote_from` being where its INVITE came from.
    pub(super) fn peer_of_a_leg(self, wrote_from: SocketAddr) -> Option<LegPeer> {
        match self {
            Self::Peer(name) => Some(LegPeer { name: name.into(), last_at: Some(wrote_from) }),
            Self::In(_) | Self::Unknown => None,
        }
    }

    /// The trust zone a leg it opens is with.
    pub(super) fn zone_of_a_leg(self) -> Option<Box<str>> {
        match self {
            Self::In(zone) => Some(zone.into()),
            Self::Peer(_) | Self::Unknown => None,
        }
    }

    pub(super) fn is_unknown(self) -> bool {
        self == Self::Unknown
    }

    /// Whether `leg` is with it: what it asks is of that leg.
    pub(super) fn is_of(self, leg: &Leg) -> bool {
        Sender::with(leg) == self
    }

    /// Whether a response it sends, of no transaction found yet, may be of `leg`: the leg
    /// is with it, or has not heard its callee, whose trust zone is then not known.
    pub(super) fn may_answer_on(self, leg: &Leg) -> bool {
        self.is_of(leg) || (Sender::with(leg).is_unknown() && matches!(self, Self::In(_)))
    }
}

/// The name of who sent what `event` carries, held by whoever keeps it.
pub(super) fn name_kept(event: &CallEvent) -> Option<&Arc<str>> {
    match event {
        CallEvent::Sip { peer, zone, .. } | CallEvent::Cancelled { peer, zone, .. } => {
            peer.as_ref().or(zone.as_ref())
        }
        _ => None,
    }
}
