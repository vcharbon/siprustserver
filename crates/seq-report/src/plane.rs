//! The names a message row's plane goes by in both renderers.

use crate::RowKind;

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
