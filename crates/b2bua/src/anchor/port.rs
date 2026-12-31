//! The media port: what the worker asks of a media relay and what the relay
//! answers. [`Open`] is awaited at a call's opening; each [`AnchorCommand`]
//! is sent with no call waiting on it; [`AnchorPort::list`] and
//! [`AnchorPort::probe`] read what the relay holds.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use async_trait::async_trait;

use super::{AnchorCommand, Unbuilt};

/// Open the session `session` of two sides on the relay pair `pair`: the
/// session allocated if the relay holds none of that name, its grant
/// answered again if it does. A far address stated before an `Open`, a
/// repeated one included, may not stand after it: the controller states
/// both sides after every `Open`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub session: String,
    pub pair: String,
    /// The side facing the a-leg.
    pub caller: OpenSide,
    /// The side facing every leg the stack dials.
    pub callee: OpenSide,
}

impl Open {
    /// The session `session` on `pair`, each side on the relay's own choice
    /// of interface.
    pub fn new(session: impl Into<String>, pair: impl Into<String>) -> Self {
        Self {
            session: session.into(),
            pair: pair.into(),
            caller: OpenSide::default(),
            callee: OpenSide::default(),
        }
    }
}

/// What an [`Open`] asks of one side: fixed for the session's life.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenSide {
    /// The relay interface the side is opened on; `None`: the relay's
    /// choice.
    pub interface: Option<String>,
    pub streams: Option<Unbuilt>,
    pub profile: Option<Unbuilt>,
    pub codecs: Option<Unbuilt>,
    pub ice: Option<Unbuilt>,
    pub dtls: Option<Unbuilt>,
}

/// What the relay granted a session: where it receives each side's party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorGrant {
    /// Where the relay receives the caller.
    pub caller: SocketAddr,
    /// Where the relay receives every party the call dials.
    pub callee: SocketAddr,
}

/// The relay granted no session; the text says why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("media relay refused: {0}")]
pub struct AnchorRefused(pub String);

/// The relay was not reached, or did not answer: a command sent may or may
/// not have taken effect.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("media relay unreachable: {0}")]
pub struct Unreachable(pub String);

/// What the relay answered a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A far address or an unaddressed side was taken, or changed nothing.
    Taken,
    /// The session is released; what it carried until then.
    Released(SessionReport),
    /// The relay held no session of that name: a repeated release, one of a
    /// session never opened, or a command on a session gone.
    NotHeld,
    /// The relay refused the command, and changed nothing; the text says
    /// why.
    Refused(String),
}

/// What a released session carried, side by side; `None`: a side never
/// allocated, or not reported. A report of no side is a release the relay
/// reported nothing of.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionReport {
    pub caller: Option<SideReport>,
    pub callee: Option<SideReport>,
}

/// What one side of a session carried: `received` from its party, `sent` to
/// it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SideReport {
    pub received: Tally,
    pub sent: Tally,
}

/// Datagrams and their bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Tally {
    pub packets: u64,
    pub bytes: u64,
}

/// What a relay holds and held, for a test's leak check: the names of the
/// sessions it holds now, and how many named sessions it granted and
/// released over its life.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probe {
    pub held: BTreeSet<String>,
    pub granted: u64,
    pub released: u64,
}

/// A media relay pair as the worker drives it. A session is known by its
/// name alone: an [`Open`] repeated under one name answers the grant it
/// gave, and a command naming it is taken from any port on the same pair,
/// whichever port opened it. Where relays behind the port differ:
/// `docs/glossary/media-relays-compared.md`.
#[async_trait]
pub trait AnchorPort: Send + Sync {
    /// The name of the relay pair this port drives: the anchor slot of every
    /// call it holds a session for names it, from the call's creation write.
    fn pair(&self) -> &str;

    /// Open the session `open` names.
    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused>;

    /// Send `command` and answer what the relay made of it.
    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable>;

    /// The names of the sessions the relay pair holds.
    async fn list(&self) -> Result<BTreeSet<String>, Unreachable>;

    /// What the relay pair holds and held ([`Probe`]).
    async fn probe(&self) -> Result<Probe, Unreachable>;

    /// Whether the relay can learn a side's source: a [`super::Far`] of
    /// [`super::MediaSource::Learned`] takes effect as stated there. A port
    /// that answers `false` holds the stated address whatever the source,
    /// so a host gives it no route stating a learned side. A port that
    /// wraps another answers what the wrapped one answers.
    fn learns_sources(&self) -> bool {
        false
    }

    /// Whether the relay can secure a side's media with SRTP keyed by the
    /// descriptions (RFC 4568). A worker given one that can seals every key a
    /// message states (ADR-0095), and is not replicated. A port that wraps another
    /// answers what the wrapped one answers.
    fn secures_media(&self) -> bool {
        false
    }
}
