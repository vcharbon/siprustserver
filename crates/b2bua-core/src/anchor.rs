//! A call anchored on a media relay: the relay's address for each side of the
//! call, where each side's party last said it receives, and what the shell is
//! told of it. A call carries an anchor only where the shell was given a relay
//! and the relay granted it a session; every function here leaves a call that
//! carries none as it is.
//!
//! The anchor rides the call record in a core-reserved `Call.ext` slot
//! ([`ANCHOR_EXT`]), so it is replicated with the call and never reaches a
//! decision backend (ADR-0016). The slot names the relay pair the session is
//! held on from the call's creation write, before any grant: its presence
//! alone makes the session's release owed ([`AnchorObligation`]). The session
//! is named from the call, by [`session_name`], so any node holding the
//! record names it alike. Its **caller side** faces the a-leg, its **callee
//! side** every leg the stack dials.

use std::net::SocketAddr;

use call::Call;
use serde::{Deserialize, Serialize};
use sip_message::sdp_sealed::KeyHandle;
use sip_message::{AnchoredStream, StreamAddress};

mod commands;
mod crossing;
mod directions;
pub mod early;
mod exchange;
mod foreign;
mod gone;
mod heard;
mod negotiated;
mod port;
mod reach;
mod refreshed;
mod renewal;
mod secured;

pub use call::features::{
    Crossing, MediaBeforeAnswer, MediaInterfaces, MediaSecurity, MediaSource, MediaSources,
    SideSecurity, SrtpSuite,
};
pub use commands::{state_far_addresses, AnchorObligation};
pub use crossing::anchor_dialled_invite;
pub(crate) use crossing::{anchor_from_retired, anchor_on_leg, is_secured};
pub use early::{EarlyDialog, EarlyKey, EARLY_DIALOGS_TRACKED};
pub use exchange::{exchange_opened, offer_moves_nothing, offer_refused, previewing};
pub use foreign::{foreign_family_rules, FOREIGN_FAMILY_REASON};
pub use gone::{session_gone_rules, GONE_REASON, GONE_TOPIC};
pub use heard::{callee_requested, callee_responded, callee_responded_inside};
pub(crate) use negotiated::{breaks_negotiation, offer_refused_for};
pub use negotiated::{first_offer_refused, offer_keys_refused, unsecured_offer_rules};
pub use port::{
    AnchorCommand, Direction, Far, FarKeys, FarSecurity, KeyRef, MediaProfile, NoticeAddress,
    Release, SideMedia, Unaddressed, Unbuilt,
};
pub use reach::offer_out_of_reach;
pub(crate) use refreshed::{answering, refresh_answered};
pub(crate) use renewal::dial_refused;
pub use renewal::{renewal_owed, renewed, unrenewed, Renewal, RenewalCause, TurnStart};
pub(crate) use secured::in_the_clear;
pub use secured::{KeysRefused, OurKey, PartyKey, SecuredSide, Spoken, ToldKeys};

/// The core-reserved `Call.ext` slot the anchor rides in: named with
/// [`b2bua_sdk::service::CORE_SLOT_PREFIX`], so no service's slice takes it,
/// and written by no rule (`MergeCallExt` leaves it).
pub const ANCHOR_EXT: &str = "@anchor";

/// What the anchor slot holds: the relay pair the call's session is held on,
/// and the relay's grant once its allocation answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Slot {
    pair: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    granted: Option<CallAnchor>,
}

/// What the relay granted a call: its session's two sides, and the early
/// dialogs of the legs it dials until one answers ([`early`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallAnchor {
    pub caller: AnchorSide,
    /// The callee side: before the answer the relay is told the attached
    /// early dialog's statement ([`early::attached`]), from the answer on
    /// this side's own.
    pub callee: AnchorSide,
    /// The in-dialog offer whose answer has not crossed yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<HeldOffer>,
    /// The early dialogs of the legs the stack dials, before the answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub early: Vec<EarlyDialog>,
    /// The last rank an early dialog took.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ranked: u32,
    /// Whether a 2xx answered the INVITE of a leg the stack dials: the
    /// early dialogs' table is closed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub answered: bool,
    /// Whether the node seals the media keys of the call's messages
    /// (ADR-0095): no description then crosses with one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keys_sealed: bool,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// An offer inside the dialog, held until its answer crosses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOffer {
    /// The side whose party made the offer.
    pub side: AnchorSideId,
    /// What the offer states of the anchored stream, once answered; `None`:
    /// it has no stream to anchor.
    pub stated: Option<Statement>,
    /// The early dialog the callee side's offer was made in, before the
    /// answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early: Option<EarlyKey>,
}

/// What a party's description states of the anchored stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    /// Where the party receives; `None`: at the unspecified address, a hold
    /// (RFC 3264 §8.4), its side keeping the address it had.
    pub far: Option<PartyAddress>,
    /// Its stream's direction, receiving nothing at the unspecified address.
    pub direction: Direction,
    /// Whether it states `a=rtcp-mux` (RFC 5761 §5.1.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rtcp_mux: bool,
    /// The line of it taken on a secured side; `None` on a plain one, and
    /// where it states none that may be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PartyKey>,
}

impl From<AnchoredStream> for Statement {
    fn from(stated: AnchoredStream) -> Self {
        let far = stated.address.map(PartyAddress::from);
        let direction = Direction::from(stated.direction);
        let direction = if far.is_some() { direction } else { direction.unreceiving() };
        Self { far, direction, rtcp_mux: stated.rtcp_mux, key: None }
    }
}

/// Where a party says it receives the anchored stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartyAddress {
    /// RTP at this IP literal and port, RTCP at `rtcp`: the relay hears the
    /// party there and sends to it.
    At { rtp: SocketAddr, rtcp: Option<SocketAddr> },
    /// At a domain name (RFC 4566 §5.7), which the stack does not resolve:
    /// the relay is told of no address, and the stream carries no media.
    Named,
}

impl PartyAddress {
    /// The far address of a side closed: the unspecified address of
    /// `local`'s family at the discard port, which no party holds. Under
    /// strict source the relay hears no one there, and `inactive` sends it
    /// nothing.
    fn closed(local: SocketAddr) -> Self {
        let nowhere = match local.ip() {
            std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        Self::At { rtp: SocketAddr::new(nowhere, 9), rtcp: None }
    }
}

impl From<StreamAddress> for PartyAddress {
    fn from(stated: StreamAddress) -> Self {
        match stated {
            StreamAddress::At { rtp, rtcp } => Self::At { rtp, rtcp },
            StreamAddress::Named => Self::Named,
        }
    }
}

/// What the shell was last told of a side: its far address, direction and
/// how it knows its party's source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Told {
    pub far: PartyAddress,
    pub direction: Direction,
    #[serde(default, skip_serializing_if = "is_stated")]
    pub source: MediaSource,
    /// The keys a secured side was told; `None` on a plain one, and on one
    /// told closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<ToldKeys>,
}

fn is_stated(source: &MediaSource) -> bool {
    *source == MediaSource::Stated
}

impl Told {
    /// A side whose relay address is `local` told closed: no media
    /// forwarded either way ([`PartyAddress::closed`]), its source stated,
    /// so that no source is taken there.
    fn closed(local: SocketAddr) -> Self {
        Self {
            far: PartyAddress::closed(local),
            direction: Direction::Inactive,
            source: MediaSource::Stated,
            keys: None,
        }
    }

    /// The IP literal the side is told to speak at.
    fn rtp(&self) -> Option<SocketAddr> {
        match self.far {
            PartyAddress::At { rtp, .. } => Some(rtp),
            PartyAddress::Named => None,
        }
    }
}

/// One side of the relay session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorSide {
    /// Where the relay receives this side's party: the address every
    /// description this side's party receives names.
    pub local: SocketAddr,
    /// Where this side's party receives, by the last of its descriptions in
    /// effect: an in-dialog offer takes effect once answered.
    pub far: Option<PartyAddress>,
    /// The direction this side's party states, by the last of its
    /// descriptions in effect.
    #[serde(default, skip_serializing_if = "Direction::is_sendrecv")]
    pub direction: Direction,
    /// Whether this side's party states `a=rtcp-mux`, by the last of its
    /// descriptions in effect.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rtcp_mux: bool,
    /// What the shell was last told of this side.
    pub stated: Option<Told>,
    /// The keys of the side; `None`: it is plain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secured: Option<SecuredSide>,
    /// The relay interface the side was asked on; `None`: the relay's choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

impl AnchorSide {
    fn new(local: SocketAddr) -> Self {
        Self {
            local,
            far: None,
            direction: Direction::SendRecv,
            rtcp_mux: false,
            stated: None,
            secured: None,
            interface: None,
        }
    }
}

impl AnchorSide {
    /// The side's party speaking under `line` from now on; a plain side is
    /// left as it is.
    fn speaks_under(&mut self, line: Option<PartyKey>) {
        if let Some(secured) = &mut self.secured {
            secured.in_use = line;
        }
    }
}

/// Which side of the relay session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorSideId {
    /// The side facing the a-leg.
    Caller,
    /// The side facing every leg the stack dials.
    Callee,
}

impl AnchorSideId {
    /// The side's name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Caller => "caller",
            Self::Callee => "callee",
        }
    }

    /// The session's other side.
    pub fn other(self) -> Self {
        match self {
            Self::Caller => Self::Callee,
            Self::Callee => Self::Caller,
        }
    }
}

impl CallAnchor {
    /// The grant of a session whose caller side the relay receives at
    /// `caller` and whose callee side at `callee`, with no far address known.
    pub fn granted(caller: SocketAddr, callee: SocketAddr) -> Self {
        Self {
            caller: AnchorSide::new(caller),
            callee: AnchorSide::new(callee),
            offered: None,
            early: Vec::new(),
            ranked: 0,
            answered: false,
            keys_sealed: false,
        }
    }

    /// This grant, `side` secured under `ours`, the keys the relay granted
    /// it.
    pub fn with_keys(mut self, side: AnchorSideId, ours: Vec<OurKey>) -> Self {
        self.side_mut(side).secured = Some(SecuredSide::granted(ours));
        self
    }

    /// This grant, each side on the relay interface `asked` names for it.
    pub fn on(mut self, asked: MediaInterfaces) -> Self {
        self.caller.interface = asked.caller;
        self.callee.interface = asked.callee;
        self
    }

    fn side_mut(&mut self, side: AnchorSideId) -> &mut AnchorSide {
        match side {
            AnchorSideId::Caller => &mut self.caller,
            AnchorSideId::Callee => &mut self.callee,
        }
    }

    fn side(&self, side: AnchorSideId) -> &AnchorSide {
        match side {
            AnchorSideId::Caller => &self.caller,
            AnchorSideId::Callee => &self.callee,
        }
    }
}

/// The name of `call`'s relay session: its incarnation, minted at its birth
/// and in its creation write. Never its Call-ID alone: a retried INVITE is
/// born on the `call_ref` of the call it retries, and a late release of the
/// ended call would cut the new call's media.
pub fn session_name(call: &Call) -> &str {
    call.incarnation()
}

/// Whether `call`'s record owes the release of its relay session: it carries
/// the anchor slot, read or not, a grant in it or none.
pub fn session_owed(call: &Call) -> bool {
    call.ext.as_ref().is_some_and(|ext| ext.contains_key(ANCHOR_EXT))
}

/// The anchor slot `call` carries, `None` when it carries none or it does not
/// read.
fn slot_of(call: &Call) -> Option<Slot> {
    slot_in(call.ext.as_ref())
}

/// The anchor slot `ext`, a call's extension map, carries.
fn slot_in(ext: Option<&call::ExtMap>) -> Option<Slot> {
    let slot = ext?.get(ANCHOR_EXT)?;
    serde_json::from_value(slot.clone()).ok()
}

/// What the relay granted the call whose extension map is `ext`: the read a
/// rule makes of its call's view.
fn granted_in(ext: Option<&call::ExtMap>) -> Option<CallAnchor> {
    slot_in(ext)?.granted
}

/// `call` carrying `slot`.
fn put_slot(call: &mut Call, slot: &Slot) {
    if let Ok(slot) = serde_json::to_value(slot) {
        call::helpers::set_call_ext(call, ANCHOR_EXT, Some(slot));
    }
}

/// The handles `call`'s anchor names: of every key a side is spoken to under,
/// or may be once an offer held is answered or an early dialog is the one
/// heard. None for a call carrying no grant.
pub fn handles_in_effect(call: &Call) -> Vec<KeyHandle> {
    let slot = call.ext.as_ref().and_then(|ext| ext.get(ANCHOR_EXT));
    slot.map_or_else(Vec::new, |slot| KeyHandle::named_in(slot.to_string().as_bytes()))
}

/// What the relay granted `call`, `None` when it carries no grant.
pub fn anchor_of(call: &Call) -> Option<CallAnchor> {
    slot_of(call)?.granted
}

/// `call` owing the release of a session on the relay pair `pair`, no grant
/// yet: what its creation write carries when the shell was given a relay. A
/// call that carries the slot keeps it as it is.
pub fn owe_session(call: &mut Call, pair: &str) {
    if !session_owed(call) {
        put_slot(call, &Slot { pair: pair.to_string(), granted: None });
    }
}

/// `call` holding `granted`, the relay pair `pair`'s grant of its session.
pub fn grant_session(call: &mut Call, pair: &str, granted: &CallAnchor) {
    put_slot(call, &Slot { pair: pair.to_string(), granted: Some(granted.clone()) });
}

/// `call` owing no relay session: a turn that ended it at its birth with no
/// route asked the relay for nothing.
pub fn disown_session(call: &mut Call) {
    call::helpers::set_call_ext(call, ANCHOR_EXT, None);
}

/// `call` holding `anchor` as its grant, on the slot it carries; a call
/// carrying none is left as it is.
fn set_anchor(call: &mut Call, anchor: &CallAnchor) {
    if let Some(mut slot) = slot_of(call) {
        slot.granted = Some(anchor.clone());
        put_slot(call, &slot);
    }
}

/// `to`, the record a discarded turn's call goes on from, carrying the
/// anchor slot `from`, that turn's call, carries, and none where `from`
/// carries none: a turn that asked the relay owes the session, and a turn
/// that ended the call at its birth with no route owes none.
pub fn carry_anchor(from: &Call, to: &mut Call) {
    let slot = from.ext.as_ref().and_then(|ext| ext.get(ANCHOR_EXT)).cloned();
    if slot.is_some() || session_owed(to) {
        call::helpers::set_call_ext(to, ANCHOR_EXT, slot);
    }
}

/// The relay's address on the side of `call`'s session facing `leg_id`: the
/// address the `c=` lines of a description leaving on that leg state. `None`
/// where `call` carries no grant.
pub fn relay_address_facing(call: &Call, leg_id: &str) -> Option<std::net::IpAddr> {
    Some(anchor_of(call)?.side(facing(call, leg_id)).local.ip())
}

/// The side of the session facing `leg_id`.
pub fn facing(call: &Call, leg_id: &str) -> AnchorSideId {
    if call.a_leg.leg_id == leg_id {
        AnchorSideId::Caller
    } else {
        AnchorSideId::Callee
    }
}

#[cfg(test)]
#[path = "anchor/tests.rs"]
mod tests;
