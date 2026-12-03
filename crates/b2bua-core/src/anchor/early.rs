//! The early dialogs of the legs the stack dials, as the relay's callee side
//! knows them before the answer (RFC 3261 §12.1.2): each early dialog's own
//! statement of the anchored stream, the early media its provisionals claim
//! (RFC 5009), and which one the callee side is **attached** to. A caller
//! renders one early stream, so the relay is told one far address for the
//! callee side: the attached dialog's.
//!
//! The attached dialog is the one stated most recently that is still alive,
//! but that a dialog that claims early media toward the caller (its latest
//! `P-Early-Media` states `sendrecv` or `sendonly`) is displaced only by a
//! later claiming one. A dialog's rank moves up on a description that
//! differs from its last one and on a new claim (from claiming nothing to
//! claiming) alone: a repeat, a withdrawal, `recvonly` and `inactive` move
//! nothing. The attached dialog is, among the dialogs that stated a
//! description, the claiming one of highest rank, else the one of highest
//! rank. The same rule picks the next one when the attached dialog ends.
//! The 2xx closes the table: the winner's statement becomes the callee
//! side's, and a winner whose description the table does not hold closes
//! the side.

use call::{Call, DialogState, LegState};
use serde::{Deserialize, Serialize};

use super::{CallAnchor, Direction, Statement};

/// The early dialogs the table tracks a leg at most: a forking callee shows
/// about five. A new one past the cap drops the leg's first dialog that
/// stated no description, else, where the new one states a description, the
/// leg's dialog of lowest rank that is not attached; else the new one is not
/// tracked.
pub const EARLY_DIALOGS_TRACKED: usize = 8;

/// An early dialog of a leg the stack dials, by the leg and the peer's tag
/// (RFC 3261 §12.1.2); a provisional with no To tag is the leg's dialog of
/// the empty tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyKey {
    pub leg: String,
    pub tag: String,
}

impl EarlyKey {
    pub fn new(leg: impl Into<String>, tag: impl Into<String>) -> Self {
        Self { leg: leg.into(), tag: tag.into() }
    }
}

/// What the table holds of one early dialog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyDialog {
    pub dialog: EarlyKey,
    /// What the dialog's party last stated of the anchored stream; `None`
    /// before it states a description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stated: Option<Statement>,
    /// The direction its latest `P-Early-Media` states, from the callee's
    /// view (RFC 5009); `None` before a provisional of the dialog states one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_media: Option<Direction>,
    /// The order among the call's of its latest description that differed
    /// from its last one, or of its latest new claim.
    pub rank: u32,
}

impl EarlyDialog {
    /// Whether the dialog claims early media toward the caller.
    fn claims(&self) -> bool {
        self.early_media.is_some_and(claims)
    }
}

/// Whether a `P-Early-Media` direction claims early media toward the caller:
/// `sendrecv` and `sendonly` let the callee's media flow to her.
fn claims(direction: Direction) -> bool {
    matches!(direction, Direction::SendRecv | Direction::SendOnly)
}

/// What a provisional of an early dialog says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Provisional {
    /// What its description states of the anchored stream.
    pub stated: Option<Statement>,
    /// The direction its `P-Early-Media` states.
    pub early_media: Option<Direction>,
}

/// What a provisional changed in the table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    /// The leg held [`EARLY_DIALOGS_TRACKED`] and one dialog is not tracked:
    /// one that was not attached, dropped for the new one, or the new one.
    pub dropped: bool,
}

/// What room a full leg makes for a new early dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Room {
    /// The leg holds fewer than [`EARLY_DIALOGS_TRACKED`].
    Free,
    /// A dialog that was not attached was dropped.
    Made,
    /// No dialog may go: the new one is not tracked.
    None,
}

/// The dialog `anchor`'s callee side is attached to before the answer:
/// among the early dialogs that stated a description, the claiming one of
/// highest rank, else the one of highest rank.
pub fn attached(anchor: &CallAnchor) -> Option<&EarlyDialog> {
    anchor.early.iter().filter(|d| d.stated.is_some()).max_by_key(|d| (d.claims(), d.rank))
}

/// `anchor` once a provisional of `dialog` said `heard`. A table the answer
/// closed is left as it is.
pub(super) fn provisional(anchor: &mut CallAnchor, dialog: &EarlyKey, heard: Provisional) -> Heard {
    if anchor.answered {
        return Heard::default();
    }
    let mut outcome = Heard::default();
    if !tracked(anchor, dialog) {
        match make_room(anchor, &dialog.leg, heard.stated.is_some()) {
            Room::Free => {}
            Room::Made => outcome.dropped = true,
            Room::None => return Heard { dropped: true },
        }
        let fresh =
            EarlyDialog { dialog: dialog.clone(), stated: None, early_media: None, rank: 0 };
        anchor.early.push(fresh);
    }
    let rank = anchor.ranked.saturating_add(1);
    let Some(entry) = anchor.early.iter_mut().find(|d| d.dialog == *dialog) else {
        return outcome;
    };
    let (stated_before, claimed_before) = (entry.stated, entry.claims());
    if let Some(early_media) = heard.early_media {
        entry.early_media = Some(early_media);
    }
    if let Some(stated) = heard.stated {
        entry.stated = Some(restated(entry.stated, stated));
    }
    if entry.stated != stated_before || (entry.claims() && !claimed_before) {
        entry.rank = rank;
        anchor.ranked = rank;
    }
    outcome
}

/// `anchor` once `dialog`'s party stated `stated` inside its early dialog
/// (an UPDATE or PRACK exchange, RFC 3311, RFC 3262). A table the answer
/// closed is left as it is.
pub(super) fn stated_inside(anchor: &mut CallAnchor, dialog: &EarlyKey, stated: Statement) {
    provisional(anchor, dialog, Provisional { stated: Some(stated), early_media: None });
}

/// `anchor` with `dialog` ended: a 199 ended it (RFC 6228).
pub(super) fn ended(anchor: &mut CallAnchor, dialog: &EarlyKey) {
    anchor.early.retain(|d| d.dialog != *dialog);
}

/// `anchor` with every early dialog of `leg` ended: a final that is no 2xx
/// answered the INVITE that dialled it (RFC 3261 §12.1).
pub(super) fn leg_failed(anchor: &mut CallAnchor, leg: &str) {
    anchor.early.retain(|d| d.dialog.leg != leg);
}

/// `anchor` once `dialog` answered with a 2xx stating `stated`: the callee
/// side takes what it states, a hold keeping the address the dialog last
/// stated, else what the dialog last stated; the table closes. Where the
/// side holds no address of the dialog's, it is closed ([`closed`]), never
/// left on an earlier fork's address, in the direction the 2xx states, else
/// `inactive`. Whether it was closed for want of any description of the
/// dialog. A table already closed is left as it is.
pub(super) fn answered(
    anchor: &mut CallAnchor,
    dialog: &EarlyKey,
    stated: Option<Statement>,
) -> bool {
    if anchor.answered {
        return false;
    }
    let own = anchor.early.iter().find(|d| d.dialog == *dialog).and_then(|d| d.stated);
    let taken = match stated {
        Some(stated) => Some(restated(own, stated)),
        None => own,
    };
    let side = &mut anchor.callee;
    let shut = match taken {
        Some(Statement { far: Some(far), direction, rtcp_mux }) => {
            side.far = Some(far);
            side.direction = direction;
            side.rtcp_mux = rtcp_mux;
            false
        }
        Some(Statement { far: None, direction, rtcp_mux }) if side.far.is_some() => {
            side.direction = direction;
            side.rtcp_mux = rtcp_mux;
            false
        }
        None if side.far.is_some() => false,
        _ => {
            side.far = Some(closed(side.local));
            side.direction = taken.map_or(Direction::Inactive, |t| t.direction);
            side.rtcp_mux = false;
            taken.is_none()
        }
    };
    anchor.early.clear();
    anchor.answered = true;
    shut
}

/// The far address of a side closed: the unspecified address of `local`'s
/// family at the discard port, which no party holds. Under strict source
/// the relay hears no one there, and `inactive` sends it nothing.
fn closed(local: std::net::SocketAddr) -> super::PartyAddress {
    let nowhere = match local.ip() {
        std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    super::PartyAddress::At { rtp: std::net::SocketAddr::new(nowhere, 9), rtcp: None }
}

/// `anchor` with each early dialog `call` no longer holds alive dropped: its
/// leg gone or ended, or its dialog in another state than early. Whether it
/// dropped any.
pub(super) fn prune(anchor: &mut CallAnchor, call: &Call) -> bool {
    let before = anchor.early.len();
    anchor.early.retain(|d| alive(call, &d.dialog));
    anchor.early.len() != before
}

/// Whether `call` holds `dialog` alive: its leg is not ended, and it holds no
/// dialog of that tag in another state than early.
fn alive(call: &Call, dialog: &EarlyKey) -> bool {
    let Some(leg) = call.b_legs.iter().find(|l| l.leg_id == dialog.leg) else { return false };
    leg.state() != LegState::Terminated
        && !leg.dialogs.iter().any(|d| d.peer_tag == dialog.tag && d.state != DialogState::Early)
}

/// `stated` as it takes effect over `before`: a hold (no address) keeps the
/// address the dialog held (RFC 3264 §8.4).
fn restated(before: Option<Statement>, stated: Statement) -> Statement {
    match (stated.far, before.and_then(|b| b.far)) {
        (None, Some(far)) => Statement { far: Some(far), ..stated },
        _ => stated,
    }
}

/// Whether `anchor`'s table holds `dialog`.
fn tracked(anchor: &CallAnchor, dialog: &EarlyKey) -> bool {
    anchor.early.iter().any(|d| d.dialog == *dialog)
}

/// `anchor` with room for one more early dialog of `leg`, one stating a
/// description where `described`: where the leg holds
/// [`EARLY_DIALOGS_TRACKED`], its first dialog that stated no description
/// goes, else, for a described one alone, its dialog of lowest rank that is
/// not attached. A dialog that stated a description never goes for one that
/// states none.
fn make_room(anchor: &mut CallAnchor, leg: &str, described: bool) -> Room {
    let held = anchor.early.iter().filter(|d| d.dialog.leg == leg).count();
    if held < EARLY_DIALOGS_TRACKED {
        return Room::Free;
    }
    let keep = attached(anchor).map(|d| d.dialog.clone());
    let victim = anchor
        .early
        .iter()
        .filter(|d| d.dialog.leg == leg && Some(&d.dialog) != keep.as_ref())
        .filter(|d| described || d.stated.is_none())
        .min_by_key(|d| d.stated.map(|_| d.rank))
        .map(|d| d.dialog.clone());
    match victim {
        Some(victim) => {
            ended(anchor, &victim);
            Room::Made
        }
        None => Room::None,
    }
}

#[cfg(test)]
#[path = "early/tests.rs"]
mod tests;
