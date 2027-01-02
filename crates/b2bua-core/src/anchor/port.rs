//! What the shell hands a call's relay with no call waiting on it: a side's
//! far address and direction ([`Far`]), a side whose party names no address
//! ([`Unaddressed`]), the session's release ([`Release`]). Each names the
//! session by the call's name ([`super::session_name`]) and nothing else, so
//! any node holding the record commands it alike.

use std::net::SocketAddr;
use std::sync::Arc;

use call::features::{MediaInterfaces, MediaSource, SrtpSuite};
use call::helpers::caller_answered;
use call::{Call, CdrEvent, CdrEventType};
use serde::{Deserialize, Serialize};
use sip_message::SdpDirection;

use super::{anchor_of, session_name, AnchorSideId};
use crate::rules::promote_pem::PROMOTED;

mod security;

pub use security::{FarKeys, FarSecurity, KeyRef};

/// The reason the rule `cancel-200-crossing` gives the CDR's event of its 2xx, an
/// answer of the callee's alone.
const CANCEL_CROSSING: &str = "cancel_crossing";

/// A field reserved for a later relay feature: always `None`, since no
/// value of it exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unbuilt {}

/// Which way a party's anchored stream flows, as that party states it
/// (RFC 3264 §6.1): `SendOnly` is a party that sends and receives nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    #[default]
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    /// Whether this is `SendRecv`, the direction a description stating none
    /// has.
    pub fn is_sendrecv(&self) -> bool {
        *self == Direction::SendRecv
    }

    /// This direction with no receiving: what a party at the unspecified
    /// address states, since nothing can be sent to it (RFC 3264 §8.4).
    pub(crate) fn unreceiving(self) -> Self {
        match self {
            Direction::SendRecv | Direction::SendOnly => Direction::SendOnly,
            Direction::RecvOnly | Direction::Inactive => Direction::Inactive,
        }
    }
}

impl From<SdpDirection> for Direction {
    fn from(stated: SdpDirection) -> Self {
        match stated {
            SdpDirection::SendRecv => Direction::SendRecv,
            SdpDirection::SendOnly => Direction::SendOnly,
            SdpDirection::RecvOnly => Direction::RecvOnly,
            SdpDirection::Inactive => Direction::Inactive,
        }
    }
}

/// Where a relay sends the notices of the sessions a node commands: a value
/// the host gives the node with its relay, which the engine carries and
/// never reads.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NoticeAddress(Arc<str>);

impl NoticeAddress {
    pub fn new(address: impl Into<Arc<str>>) -> Self {
        Self(address.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A command the shell hands a call's relay with no call waiting on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorCommand {
    Far(Far),
    Unaddressed(Unaddressed),
    Release(Release),
}

impl AnchorCommand {
    /// The name of the session the command is on.
    pub fn session(&self) -> &str {
        match self {
            AnchorCommand::Far(far) => &far.session,
            AnchorCommand::Unaddressed(unaddressed) => &unaddressed.session,
            AnchorCommand::Release(release) => &release.session,
        }
    }
}

/// Side `side` of `session` hears its party only from `rtp` and `rtcp`, and
/// sends the other side's media to them, as far as `direction` lets it: no
/// RTP to a party that receives nothing (RFC 3264 §6.1). Under
/// [`MediaSource::Learned`] the side takes the source its party's media
/// comes from in place of `rtp` and `rtcp`, each apart, and holds to it, a
/// source at the stated address preferred; a relay whose port cannot learn
/// (`AnchorPort::learns_sources` in `b2bua`) holds the stated address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Far {
    pub session: String,
    pub side: AnchorSideId,
    /// The side's stream: 0, the one stream a session carries.
    pub stream: u16,
    pub rtp: SocketAddr,
    /// Where the party receives RTCP; `None`: nowhere the relay can send to.
    pub rtcp: Option<SocketAddr>,
    /// The direction the side's party states of its stream.
    pub direction: Direction,
    /// How the side knows its party's source: the route's, for the trunk
    /// the side faces; a side closed is always [`MediaSource::Stated`].
    pub source: MediaSource,
    /// Where the relay sends the session's notices: the commanding node's
    /// [`NoticeAddress`]. The core emits `None`; the node states its own as
    /// it hands the command over.
    pub notices: Option<NoticeAddress>,
    /// How the side's media is secured.
    pub security: FarSecurity,
    pub ice: Option<Unbuilt>,
    pub dtls: Option<Unbuilt>,
}

impl Far {
    /// Side `side` of `session`'s stream 0 at `rtp` and `rtcp`, flowing
    /// `direction`, its source [`MediaSource::Stated`], no notice address
    /// stated.
    pub fn new(
        session: impl Into<String>,
        side: AnchorSideId,
        rtp: SocketAddr,
        rtcp: Option<SocketAddr>,
        direction: Direction,
    ) -> Self {
        Self {
            session: session.into(),
            side,
            stream: 0,
            rtp,
            rtcp,
            direction,
            source: MediaSource::Stated,
            notices: None,
            security: FarSecurity::Plain,
            ice: None,
            dtls: None,
        }
    }

    /// This far address, its side knowing its party's source by `source`.
    pub fn with_source(self, source: MediaSource) -> Self {
        Self { source, ..self }
    }

    /// This far address, its side secured by `security`.
    pub fn with_security(self, security: FarSecurity) -> Self {
        Self { security, ..self }
    }
}

/// Side `side`'s party of `session` names a domain, no address the relay can
/// send to ([`super::PartyAddress::Named`]): the side keeps the far address
/// it holds, and the shell counts the case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unaddressed {
    pub session: String,
    pub side: AnchorSideId,
    /// The side's stream: 0, the one stream a session carries.
    pub stream: u16,
}

impl Unaddressed {
    /// Side `side` of `session`'s stream 0, unaddressed.
    pub fn new(session: impl Into<String>, side: AnchorSideId) -> Self {
        Self { session: session.into(), side, stream: 0 }
    }
}

/// `session` is released: the call holding it has ended. The relay answers
/// with the session's report, or that it held no such session. All but its name
/// is for the shell's record and counts, nothing a relay acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub session: String,
    pub caller: SideMedia,
    pub callee: SideMedia,
    /// When the call was first answered, in epoch milliseconds; `None`: its caller
    /// never was, whatever a callee answered.
    pub answered_at: Option<i64>,
    /// The relay interface each side was asked on; `None`: the relay's choice.
    pub interfaces: MediaInterfaces,
}

impl Release {
    /// The release of `session`, of whose sides nothing is known.
    pub fn new(session: impl Into<String>) -> Self {
        let (caller, callee) = (SideMedia::default(), SideMedia::default());
        let (answered_at, interfaces) = (None, MediaInterfaces::default());
        Self { session: session.into(), caller, callee, answered_at, interfaces }
    }

    /// The release of `call`'s session.
    pub fn of(call: &Call) -> Self {
        let anchor = anchor_of(call);
        let media = |side| anchor.as_ref().map(|anchor| anchor.side(side).media());
        let interface = |side| anchor.as_ref()?.side(side).interface.clone();
        let answer = call.cdr_events.iter().find(|event| answers_caller(event));
        let answered = answer.filter(|_| caller_answered(call));
        Self {
            session: session_name(call).to_string(),
            caller: media(AnchorSideId::Caller).unwrap_or_default(),
            callee: media(AnchorSideId::Callee).unwrap_or_default(),
            answered_at: answered.map(|event| event.timestamp),
            interfaces: MediaInterfaces {
                caller: interface(AnchorSideId::Caller),
                callee: interface(AnchorSideId::Callee),
            },
        }
    }
}

/// Whether `event` is an answer its caller had: a callee's, or the promotion of a
/// provisional.
fn answers_caller(event: &CdrEvent) -> bool {
    let reason = event.reason.as_deref();
    match event.event_type {
        CdrEventType::Answer => reason != Some(CANCEL_CROSSING),
        CdrEventType::Provisional => reason == Some(PROMOTED),
        _ => false,
    }
}

/// How the media of a side stood as its session was released.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SideMedia {
    /// `None`: not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<MediaProfile>,
    /// The suite a secured side's party last spoke under, where it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suite: Option<SrtpSuite>,
    /// The direction the side's party last stated; `None`: it stated none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
}

/// Whether a side's media is in the clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaProfile {
    Rtp,
    Srtp,
}
