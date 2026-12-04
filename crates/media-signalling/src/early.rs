//! The early dialogs of an initial INVITE's offer until its 2xx (RFC 3261
//! §12.1.2, §13.2.1), as the media rules read them: each dialog's last
//! answer, the early media the messages of the dialog toward the caller
//! state (RFC 5009 §8), and whose answer is in force. A party that renders
//! one early stream, or a relay that anchors the call and forwards one,
//! takes the **attached** dialog's:
//!
//! - among the live dialogs that answered, a dialog that claims early media
//!   toward the caller (its latest `P-Early-Media` states `sendrecv` or
//!   `sendonly`) first, then the dialog of highest rank;
//! - a dialog's rank rises on an answer that differs from its last one (in
//!   its address, its direction or its RTCP multiplexing, not in its
//!   payload types) and on a new claim (from claiming nothing to claiming)
//!   alone: a repeat, a withdrawal, `recvonly` and `inactive` raise nothing;
//! - its answer is in force narrowed by its own `P-Early-Media`; once no
//!   live dialog that answered is left, the last one in force holds
//!   `inactive`: no early media crosses;
//! - every other live dialog that answered stands aside, its own answer
//!   narrowed by its own `P-Early-Media`.

use std::collections::BTreeMap;

use rtp_rules::{Description, Direction};
use sip_message::sdp_doc::SdpDirection;

use crate::described::narrowed_by;

/// One early dialog as its messages state it.
#[derive(Debug, Default)]
struct Dialog {
    answer: Option<Description>,
    early_media: Option<SdpDirection>,
    rank: u64,
}

impl Dialog {
    fn claims(&self) -> bool {
        self.early_media.is_some_and(claims)
    }
}

/// Whether a `P-Early-Media` direction claims early media toward the caller.
fn claims(direction: SdpDirection) -> bool {
    matches!(direction, SdpDirection::SendRecv | SdpDirection::SendOnly)
}

/// The live early dialogs of one offer, by the To tag of each, and the
/// answer put in force last, as its dialog stated it.
#[derive(Debug, Default)]
pub(crate) struct Early {
    dialogs: BTreeMap<String, Dialog>,
    ranked: u64,
    last_in_force: Option<Description>,
}

impl Early {
    /// Dialog `tag` stated `answer` and `early_media`, each where given. A
    /// dialog the table does not hold is taken where `opens` (a provisional
    /// to the INVITE), else left out: only a provisional makes an early
    /// dialog (§12.1).
    pub(crate) fn states(
        &mut self,
        tag: &str,
        answer: Option<Description>,
        early_media: Option<SdpDirection>,
        opens: bool,
    ) {
        if !opens && !self.dialogs.contains_key(tag) {
            return;
        }
        let rank = self.ranked.saturating_add(1);
        let dialog = self.dialogs.entry(tag.to_string()).or_default();
        let claimed = dialog.claims();
        let mut raised = false;
        if let Some(answer) = answer {
            raised = dialog.answer.as_ref().is_none_or(|last| differs(last, &answer));
            dialog.answer = Some(answer);
        }
        if let Some(early_media) = early_media {
            dialog.early_media = Some(early_media);
        }
        if raised || (dialog.claims() && !claimed) {
            dialog.rank = rank;
            self.ranked = rank;
        }
    }

    /// Dialog `tag` ended: a 199 ended it (RFC 6228).
    pub(crate) fn ends(&mut self, tag: &str) {
        self.dialogs.remove(tag);
    }

    /// The tags of the live dialogs.
    pub(crate) fn tags(&self) -> Vec<String> {
        self.dialogs.keys().cloned().collect()
    }

    /// The answer in force now, as its dialog stated it, narrowed by its
    /// early media; `None` before any dialog answered.
    pub(crate) fn in_force(&mut self) -> Option<Description> {
        let Some((_, dialog, answer)) = self.attached() else {
            let last = self.last_in_force.clone()?;
            return Some(Description { direction: Direction::Inactive, ..last });
        };
        let in_force = narrowed(dialog, answer.clone());
        self.last_in_force = Some(answer.clone());
        Some(in_force)
    }

    /// Dialog `tag`'s own answer narrowed by its early media, when it is a
    /// live dialog that answered and is not the one attached.
    pub(crate) fn aside(&self, tag: &str) -> Option<Description> {
        let (attached, _, _) = self.attached()?;
        let dialog = self.dialogs.get(tag).filter(|_| attached != tag)?;
        Some(narrowed(dialog, dialog.answer.clone()?))
    }

    /// The attached dialog, its tag and its answer.
    fn attached(&self) -> Option<(&str, &Dialog, &Description)> {
        self.dialogs
            .iter()
            .filter_map(|(tag, d)| Some((tag.as_str(), d, d.answer.as_ref()?)))
            .max_by_key(|(_, d, _)| (d.claims(), d.rank))
    }
}

/// `answer`, `dialog`'s, narrowed by its early media.
fn narrowed(dialog: &Dialog, answer: Description) -> Description {
    match dialog.early_media {
        Some(by) => narrowed_by(answer, by),
        None => answer,
    }
}

/// Whether an early dialog's `next` answer differs from its `last` one, so
/// that it raises the dialog's rank, or is read again aside: in its RTP or
/// RTCP address (the RTP one where it multiplexes, RFC 5761) or its
/// direction. Another payload type alone is the same stream to the dialogs'
/// order.
pub(crate) fn differs(last: &Description, next: &Description) -> bool {
    (last.rtp, last.rtcp, last.direction) != (next.rtp, next.rtcp, next.direction)
}

/// Whether `a` and `b` state the same stream, payload types included,
/// whatever their instants.
pub(crate) fn same_stream(a: &Description, b: &Description) -> bool {
    (a.rtp, a.rtcp, a.direction, &a.payload_types) == (b.rtp, b.rtcp, b.direction, &b.payload_types)
}
