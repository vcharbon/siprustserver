//! Per-leg record ([`Leg`]) and its role enum; its state is derived in
//! [`crate::model::leg_state`]. Dialog
//! internals live in [`crate::model::dialog`]; the enclosing call record in
//! [`crate::model::record`].

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use super::dialogs::Dialogs;
use super::message_ring::MessageRing;
use super::request_record::RequestRecord;
use super::sdp_session::{DialogSdpSession, LegSdpFacts};
use super::services::ExtMap;
use super::session_timer::LegSessionTimer;

/// Remote peer endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteInfo {
    pub address: String,
    pub port: u16,
}

/// The authenticated peer a leg is with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegPeer {
    pub name: String,
    /// Where it last wrote on the leg from. Several boxes may prove one name: what is
    /// for the leg goes to this one before the others, while it is connected. An IP
    /// address and a port: a copy of the call carries no IPv6 scope or flow label.
    #[serde(default)]
    pub last_at: Option<SocketAddr>,
}

impl LegPeer {
    /// The peer `name`, not heard yet.
    pub fn named(name: impl Into<String>) -> Self {
        Self { name: name.into(), last_at: None }
    }
}

/// Explicit per-leg role (ADR-0014). Read via [`crate::helpers::leg_kind`],
/// which defaults from `legId` when absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LegKind {
    A,
    Destination,
    Media,
    TransferTarget,
}

/// Whether a dialled leg's callee rang, as the call record states it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ring {
    /// No 180–189 to the leg's INVITE is on record.
    #[default]
    Silent,
    /// The leg's INVITE received a 180–189 provisional.
    Rang,
}

impl Ring {
    /// Whether a 180–189 to the leg's INVITE is on record.
    pub fn rang(self) -> bool {
        self == Ring::Rang
    }
}

/// Per-leg state. `legId` is `"a"`, `"b-1"`, `"b-2"`, …
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Leg {
    pub leg_id: String,
    pub call_id: String,
    pub source: RemoteInfo,
    /// The leg's dialogs in every state: several while early (forking), one
    /// confirmed at most.
    pub dialogs: Dialogs,
    /// B2BUA's local address on this leg (§12.1.1's local URI) as the
    /// dialog-creating INVITE stated it, display name included, tag excluded:
    /// the From of every request this side sends in the leg's dialogs.
    pub local_uri: Option<String>,
    /// Remote party's address on this leg, in the same form: the To of every
    /// such request.
    pub remote_uri: Option<String>,
    /// The URI of this stack's Contact on the leg, allocated once when the
    /// leg is created: every message of the leg that states a Contact states
    /// this one, whichever copy of the call sends it (ADR-0055 §14).
    pub contact: String,
    /// Request-URI of the outbound INVITE — needed for CANCEL (§9.1).
    pub invite_request_uri: Option<String>,
    /// The request record of the leg's dialog-creating INVITE (ADR-0055 §2):
    /// the one this stack dialled, or on the originator's leg the one it
    /// received ([`crate::model::leg_invite`] reads it).
    pub invite: Option<RequestRecord>,
    /// On a leg whose INVITE this stack received: the tag of the dialog this
    /// stack answers that INVITE under where no callee dialog names one —
    /// set with the leg's first dialog, moved to the dialog a 2xx confirms
    /// (RFC 3261 §8.2.6.2). `None` until the leg holds a dialog.
    pub own_tag: Option<String>,
    /// Per-service opaque extension slot (ADR-0016).
    pub ext: Option<ExtMap>,
    /// Explicit leg role (ADR-0014); read via [`crate::helpers::leg_kind`].
    pub kind: Option<LegKind>,
    /// The attempt that dialled the leg; `None` on the originator's leg and
    /// on a leg a service dials for its own use (a media leg).
    pub attempt: Option<super::attempt::AttemptId>,
    /// Whether the callee rang.
    pub ring: Ring,
    /// Whether this leg takes part in the originator's session timer (RFC
    /// 4028), fixed when the stack dials it: false on a leg whose answers never
    /// reach the originator (a media leg, one dialled after the originator's
    /// INVITE completed) or one the call withholds `timer` from. A request
    /// relayed toward a leg where it is false carries no timer. `None` on the
    /// originator's leg.
    pub in_session_timer: Option<bool>,
    /// Whether generic relay/keepalive rules own this leg; read via
    /// [`crate::helpers::is_adopted`].
    pub adopted: Option<bool>,
    /// The leg's distinct SIP messages, received and sent, under the
    /// configured cap; empty while the ring is off. Written only by
    /// [`crate::helpers::record_message`].
    pub messages: MessageRing,
    /// The session descriptions crossing the leg's own dialog (its opening
    /// INVITE's, then the confirmed one), kept so another author's
    /// description continues the session its peer holds (RFC 3264 §8). An
    /// early dialog keeping its own holds it in
    /// [`Dialog::sdp_session`](super::dialog::Dialog::sdp_session). Written only
    /// by the stack's description seam.
    pub sdp_session: DialogSdpSession,
    /// What the stack keeps of the leg's session descriptions whichever of
    /// its dialogs they rode. Written only by the stack's description seam.
    pub sdp_facts: LegSdpFacts,
    /// The name of the node's local signalling address the leg lives on, a
    /// name rather than an address so it holds on every node serving the
    /// call; `None` is the node's first. A body without this slot decodes it
    /// as `None`.
    #[serde(default)]
    pub home: Option<String>,
    /// The authenticated peer the leg is with, the one its caller's INVITE came from or
    /// its own went to: nobody else's message is of the leg, and what is for the leg
    /// goes to nobody else. A name rather than an address, a connection or a
    /// certificate, each of which the peer may change during the call. `None` where
    /// peers are not authenticated. A body without this slot decodes it as `None`.
    #[serde(default)]
    pub peer: Option<Box<LegPeer>>,
    /// The trust zone the leg is with, where nobody authenticates peers and the host tells
    /// zones apart: a message from another zone is not of the leg. The caller's from its
    /// INVITE on; a dialled leg's from the first response one of its transactions took,
    /// `None` before: then a message of no transaction of it is nobody's.
    /// Nothing is sent by it. A body without this slot decodes it as `None`.
    #[serde(default)]
    pub zone: Option<Box<str>>,
    /// The latest requests of its peer that came in on another home of the leg's realm than
    /// [`Self::home`], at most [`CAME_ELSEWHERE`]: each is answered, and its answer repeated,
    /// from there, where its CANCEL and its copies come too (RFC 3261 §9.1, §18.2.2). A body
    /// without this slot decodes it as none.
    #[serde(default)]
    pub came_elsewhere: Vec<CameElsewhere>,
    /// The session timer the stack runs with the leg's party on its own account
    /// (ADR-0094), apart from the parties' own ([`Self::in_session_timer`]).
    /// `None` on a leg whose side states none, and on a media leg. The record's
    /// last field, left out while `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_timer: Option<Box<LegSessionTimer>>,
}

/// How many requests [`Leg::came_elsewhere`] keeps.
pub const CAME_ELSEWHERE: usize = 8;

/// A request that came in on another home than its leg's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameElsewhere {
    /// Its top-Via branch: its server transaction.
    pub branch: String,
    /// The name of the home it came in on, as [`Leg::home`] names one.
    pub home: Option<String>,
}

impl Leg {
    /// The name of the authenticated peer the leg is with, if any.
    pub fn peer_name(&self) -> Option<&str> {
        self.peer.as_ref().map(|peer| peer.name.as_str())
    }

    /// The home the request of the leg's peer on `branch` came in on: the leg's own but for
    /// one it keeps as come elsewhere.
    pub fn home_of(&self, branch: Option<&str>) -> Option<&str> {
        let is_it = |came: &&CameElsewhere| {
            branch.is_some_and(|branch| came.branch.eq_ignore_ascii_case(branch))
        };
        let elsewhere = self.came_elsewhere.iter().find(is_it);
        elsewhere.map_or(self.home.as_deref(), |came| came.home.as_deref())
    }

    /// Keeps that the request on `branch` came in on the home `home`, another than the
    /// leg's own.
    pub fn note_elsewhere(&mut self, branch: &str, home: Option<&str>) {
        self.came_elsewhere.retain(|came| !came.branch.eq_ignore_ascii_case(branch));
        let past = self.came_elsewhere.len().saturating_add(1).saturating_sub(CAME_ELSEWHERE);
        let (branch, home) = (branch.to_string(), home.map(str::to_string));
        let kept = std::mem::take(&mut self.came_elsewhere).into_iter().skip(past);
        self.came_elsewhere = kept.chain([CameElsewhere { branch, home }]).collect();
    }

    /// The name of whom the leg is with, its authenticated peer or else its trust zone.
    pub fn with(&self) -> Option<&str> {
        self.peer_name().or(self.zone.as_deref())
    }
}
