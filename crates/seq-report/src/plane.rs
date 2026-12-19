//! The names a message row's plane goes by in both renderers, and what they
//! say of its delivery.

use crate::{MediaFate, RowKind};

/// The CSS class and the tag of a message row's plane; `None` for a
/// lifecycle band, which is no message.
pub(crate) fn names(kind: RowKind) -> Option<(&'static str, &'static str)> {
    match kind {
        RowKind::Sip { .. } => Some(("seq-sip", "SIP")),
        RowKind::Repl { .. } => Some(("seq-repl", "REPL")),
        RowKind::Http { .. } => Some(("seq-http", "HTTP")),
        RowKind::Media { .. } => Some(("seq-media", "MEDIA")),
        RowKind::Lifecycle => None,
    }
}

/// Whether a message row is drawn as reaching its target: a media row
/// unless its packet was lost, refused or sent toward a released taker, so
/// a trace of no seen fate draws every arrow whole.
pub(crate) fn reached(kind: RowKind) -> bool {
    match kind {
        RowKind::Sip { delivered } | RowKind::Repl { delivered } | RowKind::Http { delivered } => {
            delivered
        }
        RowKind::Media { fate } => {
            !matches!(fate, MediaFate::Lost | MediaFate::Refused | MediaFate::Released)
        }
        RowKind::Lifecycle => true,
    }
}

/// The mark and the words a media row carries for its packet's fate;
/// `None` for a delivered packet and for any other row.
pub(crate) fn media_fate_note(kind: RowKind) -> Option<(&'static str, &'static str)> {
    match kind {
        RowKind::Media { fate: MediaFate::Lost } => Some(("✗", "LOST IN TRANSIT")),
        RowKind::Media { fate: MediaFate::Refused } => Some(("✗", "REFUSED")),
        RowKind::Media { fate: MediaFate::Released } => Some(("✗", "TAKER RELEASED")),
        RowKind::Media { fate: MediaFate::InFlight } => Some(("?", "NO FATE SEEN")),
        _ => None,
    }
}
