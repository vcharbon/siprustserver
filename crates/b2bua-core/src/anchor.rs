//! A call anchored on a media relay: the relay's address for each side of the
//! call, where each side's party last said it receives, and what the shell is
//! told of it. A call carries an anchor only where the shell was given a relay
//! and allocated a session for it; every function here leaves a call that
//! carries none as it is.
//!
//! The anchor rides the call record in a core-reserved `Call.ext` slot
//! ([`ANCHOR_EXT`]), so it is replicated with the call and never reaches a
//! decision backend (ADR-0016). Its **caller side** faces the a-leg, its
//! **callee side** every leg the stack dials.

use std::net::SocketAddr;

use call::Call;
use serde::{Deserialize, Serialize};
use sip_message::StreamAddress;

mod commands;
mod crossing;
mod exchange;

pub use commands::{state_far_addresses, AnchorObligation};
pub use crossing::{anchor_dialled_invite, anchor_on_leg, DialledBy};
pub use exchange::{exchange_opened, offer_refused, previewing};

/// The core-reserved `Call.ext` slot the anchor rides in: named with
/// [`b2bua_sdk::service::CORE_SLOT_PREFIX`], so no service's slice takes it,
/// and written by no rule (`MergeCallExt` leaves it).
pub const ANCHOR_EXT: &str = "@anchor";

/// A call's relay session and its two sides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallAnchor {
    /// The relay's name for the session, as its allocation gave it: every
    /// command on the session carries it.
    pub session: String,
    pub caller: AnchorSide,
    pub callee: AnchorSide,
    /// The in-dialog offer whose answer has not crossed yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<HeldOffer>,
}

/// An offer inside the dialog, held until its answer crosses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOffer {
    /// The side whose party made the offer.
    pub side: AnchorSideId,
    /// Where the offer says that party receives, once answered.
    pub far: Option<PartyAddress>,
}

/// Where a party says it receives the anchored stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartyAddress {
    /// At this IP literal and port: the relay hears the party there and
    /// sends to it.
    At(SocketAddr),
    /// At a domain name (RFC 4566 §5.7), which the stack does not resolve:
    /// the relay is told of no address, and the stream carries no media.
    Named,
}

impl From<StreamAddress> for PartyAddress {
    fn from(stated: StreamAddress) -> Self {
        match stated {
            StreamAddress::At(at) => Self::At(at),
            StreamAddress::Named => Self::Named,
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
    /// The far address the shell was last told of.
    pub stated: Option<PartyAddress>,
}

impl AnchorSide {
    fn new(local: SocketAddr) -> Self {
        Self { local, far: None, stated: None }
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

/// What the shell does for an anchored call, after the turn and with no
/// answer for the call to wait on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorCommand {
    /// Side `side` of `session` hears its party only from `far`, and sends
    /// the other side's media to it.
    Far { session: String, side: AnchorSideId, far: SocketAddr },
    /// Side `side`'s party of `session` names a domain, no address the
    /// relay can send to ([`PartyAddress::Named`]): the side keeps the far
    /// address it holds, and the shell counts the case.
    Unaddressed { session: String, side: AnchorSideId },
    /// `session` is released: the call holding it has ended.
    Release { session: String },
}

impl CallAnchor {
    /// The anchor of `session`, whose caller side the relay receives at
    /// `caller` and whose callee side at `callee`, with no far address known.
    pub fn granted(session: String, caller: SocketAddr, callee: SocketAddr) -> Self {
        Self {
            session,
            caller: AnchorSide::new(caller),
            callee: AnchorSide::new(callee),
            offered: None,
        }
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

/// The anchor `call` carries, `None` when it carries none or its slot does
/// not read.
pub fn anchor_of(call: &Call) -> Option<CallAnchor> {
    let slot = call.ext.as_ref()?.get(ANCHOR_EXT)?;
    serde_json::from_value(slot.clone()).ok()
}

/// Whether `call` has an anchor slot, read or not.
fn carries_anchor(call: &Call) -> bool {
    call.ext.as_ref().is_some_and(|ext| ext.contains_key(ANCHOR_EXT))
}

/// `call` carrying `anchor`.
pub fn set_anchor(call: &mut Call, anchor: &CallAnchor) {
    if let Ok(slot) = serde_json::to_value(anchor) {
        call::helpers::set_call_ext(call, ANCHOR_EXT, Some(slot));
    }
}

/// `to` carrying the anchor `from` carries, if any, where `to` carries none
/// ([`keep_anchor`]).
pub fn carry_anchor(from: &Call, to: &mut Call) {
    if let Some(anchor) = anchor_of(from) {
        keep_anchor(to, &anchor);
    }
}

/// `to`, the record a discarded turn's call goes on from, carrying `anchor`,
/// the anchor that turn left its call holding, where `to` carries none: the
/// session the turn allocated stays the call's, so its end releases it. A
/// record carrying an anchor keeps its own.
pub fn keep_anchor(to: &mut Call, anchor: &CallAnchor) {
    if !carries_anchor(to) {
        set_anchor(to, anchor);
    }
}

/// `call` after `write`, a service's own write to it, its anchor's slot as
/// it was before: no service, whatever its id, takes or clears the slot,
/// and a call that had no ext map before and holds an empty one after the
/// slot is put back has none again. A call whose slot `write` leaves as it
/// is, one carrying no anchor included, is left as `write` made it.
pub(crate) fn guarded_from(call: &mut Call, write: impl FnOnce(&mut Call)) {
    let slot = |call: &Call| call.ext.as_ref().and_then(|ext| ext.get(ANCHOR_EXT)).cloned();
    let held = slot(call);
    let had_ext = call.ext.is_some();
    write(call);
    if slot(call) != held {
        call::helpers::set_call_ext(call, ANCHOR_EXT, held);
        if !had_ext && call.ext.as_ref().is_some_and(|ext| ext.is_empty()) {
            call.ext = None;
        }
    }
}

/// The side of the session facing `leg_id`.
fn facing(call: &Call, leg_id: &str) -> AnchorSideId {
    if call.a_leg.leg_id == leg_id {
        AnchorSideId::Caller
    } else {
        AnchorSideId::Callee
    }
}

#[cfg(test)]
#[path = "anchor/tests.rs"]
mod tests;
